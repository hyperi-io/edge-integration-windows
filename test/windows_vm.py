"""Boot throwaway Windows Server VMs under KVM from Microsoft's evaluation disk image.

Each VM is an overlay on the image, so it needs only the space it writes. Its first
start sets the name, the address and the Administrator password and opens OpenSSH to
one key. The VMs share a bridge with this host, 10.99.0.1, which routes them out.
"""

import argparse
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from string import Template

UNATTEND = Template("""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
        publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>$name</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core"
        processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
        language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
        publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>$password</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
""")
FIRST_START = Template("""$$ErrorActionPreference = 'Stop'
Start-Transcript -Path C:\\first-start.log
$$card = (Get-NetAdapter).ifIndex
New-NetIPAddress -InterfaceIndex $$card -IPAddress $address -PrefixLength 24 `
    -DefaultGateway $gateway
Set-DnsClientServerAddress -InterfaceIndex $$card -ServerAddresses $dns
New-Item -ItemType Directory -Path C:\\ProgramData\\ssh -Force
$$keys = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'
Set-Content -LiteralPath $$keys -Value '$key' -Encoding ASCII
icacls.exe $$keys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F'
New-NetFirewallRule -Name test-ssh -DisplayName 'Test SSH' -Direction Inbound `
    -Protocol TCP -LocalPort 22 -Action Allow -Profile Any
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd
""")
SETUP_COMPLETE = (
    "powershell.exe -NoProfile -ExecutionPolicy Bypass"
    " -File C:\\Windows\\Setup\\Scripts\\first.ps1\r\n"
)
# What a VM says about its first start, its last ones and a crash.
LOGS = (
    "first-start.log",
    "Windows/Panther/UnattendGC/setup*.log",
    "Windows/Setup/State/State.ini",
    "Windows/System32/LogFiles/Srt/*.txt",
    "Windows/System32/winevt/Logs/System.evtx",
    "Windows/System32/winevt/Logs/Application.evtx",
    "Windows/System32/winevt/Logs/Microsoft-Windows-LSA%4Operational.evtx",
    "ProgramData/Microsoft/Windows/WER/Report*/*/Report.wer",
    "Windows/System32/winevt/Logs/Microsoft-Windows-GroupPolicy%4Operational.evtx",
    "Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx",
    "Windows/Minidump/*.dmp",
)
# What tells Windows it's a guest. Without it each clock read leaves the VM, and a busy
# host can stop a processor for longer than Windows allows.
HYPERV = (
    "hv-relaxed,hv-vapic,hv-spinlocks=0xfff,hv-vpindex,hv-runtime,hv-time,hv-synic,"
    "hv-stimer,hv-frequencies,hv-tlbflush,hv-ipi"
)
# Server 2025 turns Credential Guard on for a member server, and its next start then
# runs a hypervisor of its own. That fails here, as this host is a VM already.
NO_HYPERVISOR = "vmx=off,svm=off"
OVMF = Path("/usr/share/OVMF")
BRIDGE = "winbr0"
GATEWAY = "10.99.0.1"
PROCESSOR = re.compile(
    r"CPU#(\d+)\s(?:(?!CPU#).)*?RIP=(\w+) RFL=(\w+) .*?CPL=(\d) .*?HLT=(\d)", re.DOTALL
)
INTERRUPTS_ON = 0x200
PROMPT = b"(qemu) "


def run(*command: str | Path) -> str:
    """Run a command and return what it printed.

    Raises:
        RuntimeError: If it fails, with what it said.
    """
    line = [str(part) for part in command]
    done = subprocess.run(
        line, capture_output=True, encoding="utf-8", errors="replace", check=False
    )
    if done.returncode:
        raise RuntimeError(f"{line[0]} ended with {done.returncode}: {done.stderr}")
    return done.stdout


def windows_partition() -> str:
    """Return the largest partition of the attached disk, which holds Windows."""
    rows = run("lsblk", "-bnro", "NAME,SIZE,TYPE", "/dev/nbd0").splitlines()
    parts = [row.split() for row in rows if row.endswith("part")]
    return "/dev/" + max(parts, key=lambda part: int(part[1]))[0]


@contextmanager
def windows_drive(disk: Path, mode: str = "rw") -> Generator[Path]:
    """Mount the Windows drive of a VM that is off."""
    run("modprobe", "nbd", "max_part=16")
    run("qemu-nbd", "--connect=/dev/nbd0", disk)
    try:
        run("udevadm", "settle")
        run("partprobe", "/dev/nbd0")
        run("udevadm", "settle")
        # Never a TemporaryDirectory: after a failed umount it would empty the drive.
        mount = Path(tempfile.mkdtemp())
        try:
            run("mount", "-t", "ntfs-3g", "-o", mode, windows_partition(), mount)
            try:
                yield mount
            finally:
                run("umount", mount)
        finally:
            mount.rmdir()
    finally:
        run("qemu-nbd", "--disconnect", "/dev/nbd0")


def prepare(disk: Path, image: Path, files: dict[str, str]) -> None:
    """Make the overlay and write the first start's files into it."""
    run(
        *("qemu-img", "create", "-q", "-f", "qcow2"),
        *("-F", "vhdx", "-b", image.resolve(), disk),
    )
    with windows_drive(disk) as drive:
        for name, text in files.items():
            path = drive / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


def crash(dump: Path) -> str:
    """Return a crash dump's stop code and its four parameters."""
    with dump.open("rb") as file:
        start = file.read(0x60)
    if len(start) < 0x60:
        return "it was cut short"
    code, *values = struct.unpack_from("<I4x4Q", start, 0x38)
    return f"stop code 0x{code:X}, {', '.join(f'0x{value:X}' for value in values)}"


def power_off(disk: Path) -> None:
    """End a VM's process, by force where it hasn't gone after a minute."""
    running = disk.with_suffix(".pid")
    if not running.exists():
        return
    process = int(running.read_text(encoding="ascii"))
    for how in (signal.SIGTERM, signal.SIGKILL):
        with suppress(ProcessLookupError):
            os.kill(process, how)
        for _ in range(60):
            if not Path(f"/proc/{process}").exists():
                return
            time.sleep(1)
    raise RuntimeError(f"{disk.stem} is still running as process {process}")


def keep_logs(disk: Path) -> None:
    """Power a VM off, copy its logs beside its disk and print the ends of them."""
    power_off(disk)
    # It gets its last name once whole, so a copy that failed is made again.
    kept = disk.with_name(f"{disk.stem}-part")
    kept.mkdir(exist_ok=True)
    with windows_drive(disk, "ro") as drive:
        for pattern in LOGS:
            found = sorted(drive.glob(pattern))
            for log in found:
                name = str(log.relative_to(drive)).replace("/", "-")
                shutil.copyfile(log, kept / name)
            if not found:
                print(f"{disk.stem} has no {pattern}")
        dumps = [
            drive / "Windows/MEMORY.DMP",
            *(drive / "Windows/Minidump").glob("*.dmp"),
        ]
        for dump in dumps:
            if dump.exists():
                print(f"{disk.stem} {dump.name}: {crash(dump)}")
    kept = kept.rename(disk.with_name(f"{disk.stem}-logs"))
    for log in sorted(kept.iterdir()):
        if log.suffix in (".log", ".txt", ".ini"):
            coded = "utf-16" if log.read_bytes()[:2] == b"\xff\xfe" else "utf-8"
            text = log.read_text(encoding=coded, errors="replace")
            print(f"--- {disk.stem} {log.name}", *text.splitlines()[-60:], sep="\n")


def connect(tap: str) -> None:
    """Make the VM's end of the bridge, and the bridge where there is none."""
    if not Path(f"/sys/class/net/{BRIDGE}").exists():
        run("ip", "link", "add", BRIDGE, "type", "bridge")
        run("ip", "address", "add", f"{GATEWAY}/24", "dev", BRIDGE)
        run("ip", "link", "set", BRIDGE, "up")
        run("sysctl", "-qw", "net.ipv4.ip_forward=1")
        # Docker drops what is forwarded unless a rule before its own lets it through.
        run("iptables", "-I", "FORWARD", "-i", BRIDGE, "-j", "ACCEPT")
        run("iptables", "-I", "FORWARD", "-o", BRIDGE, "-j", "ACCEPT")
        run(
            *("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"{GATEWAY}/24"),
            *("!", "-o", BRIDGE, "-j", "MASQUERADE"),
        )
    run("ip", "tuntap", "add", tap, "mode", "tap")
    run("ip", "link", "set", tap, "master", BRIDGE, "up")


def start(disk: Path, number: int, memory: int, cores: int) -> None:
    """Start the VM in the background."""
    tap = f"wintap{number}"
    connect(tap)
    variables = disk.with_suffix(".vars.fd")
    variables.write_bytes((OVMF / "OVMF_VARS_4M.fd").read_bytes())
    code = OVMF / "OVMF_CODE_4M.fd"
    run(
        *("qemu-system-x86_64", "-machine", "q35,accel=kvm"),
        # Windows puts an idle host with no sign-in to sleep where it can.
        *("-global", "ICH9-LPC.disable_s3=1"),
        *("-global", "ICH9-LPC.disable_s4=1"),
        *(
            "-cpu",
            f"host,{NO_HYPERVISOR},{HYPERV}",
            "-smp",
            str(cores),
            "-m",
            f"{memory}G",
        ),
        *("-drive", f"if=pflash,format=raw,readonly=on,file={code}"),
        # A guest that writes them can hang: https://github.com/nanvix/hv/pull/1744
        *("-drive", f"if=pflash,format=raw,readonly=on,file={variables}"),
        *("-device", "ich9-ahci,id=ahci"),
        *("-drive", f"id=disk,if=none,format=qcow2,cache=unsafe,file={disk}"),
        *("-device", "ide-hd,drive=disk,bus=ahci.0"),
        *("-netdev", f"tap,id=lan,ifname={tap},script=no,downscript=no"),
        *("-device", f"e1000e,netdev=lan,mac=52:54:00:00:00:{number:02X}"),
        *("-display", "none", "-vga", "std", "-daemonize"),
        *("-pidfile", disk.with_suffix(".pid")),
        *("-monitor", f"unix:{disk.with_suffix('.sock')},server,nowait"),
    )


def wait_for_ssh(address: str, key: Path, disk: Path, minutes: int) -> None:
    """Wait until the VM runs a command over SSH.

    Raises:
        SystemExit: If it doesn't in time. Its setup logs are kept first.
    """
    command = [
        *("ssh", "-i", str(key), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"),
        *("-o", "StrictHostKeyChecking=accept-new"),
        *("-o", f"UserKnownHostsFile={key.with_name('known_hosts')}"),
        *(f"Administrator@{address}", "hostname"),
    ]
    began = time.monotonic()
    said = ""
    while time.monotonic() - began < minutes * 60:
        try:
            # A VM that stops part-way through its start can hold a session open.
            answer = subprocess.run(
                command, capture_output=True, text=True, check=False, timeout=60
            )
        except subprocess.TimeoutExpired as late:
            said = str(late)
            continue
        if answer.returncode == 0:
            seconds = time.monotonic() - began
            print(f"{answer.stdout.strip()} answers after {seconds:.0f} s")
            return
        said = answer.stderr
        time.sleep(5)
    keep_logs(disk)
    raise SystemExit(f"No SSH on {address} after {minutes} minutes: {said}")


def ask(monitor: Path, command: str) -> str:
    """Return what a VM's QEMU monitor says to a command."""
    with socket.socket(socket.AF_UNIX) as line:
        line.settimeout(20)
        line.connect(str(monitor))
        for sent in (b"", command.encode() + b"\n"):
            line.sendall(sent)
            said = b""
            while not said.endswith(PROMPT):
                part = line.recv(65536)
                if not part:
                    raise ConnectionError(f"{monitor} closed")
                said += part
    return said.decode(errors="replace")


def frozen(readings: Sequence[str]) -> list[str]:
    """Return the processors stuck in the kernel in every reading of their registers.

    A stuck one never halts, and has interrupts off or stays at one address.
    """
    stuck = []
    found = [{one[0]: one for one in PROCESSOR.findall(text)} for text in readings]
    for number, (_, address, *_) in found[0].items():
        # A VM that restarts between readings can show fewer processors in one.
        states = [processors[number] for processors in found if number in processors]
        if len(states) < len(found):
            continue
        working = all((level, halted) == ("0", "0") for *_, level, halted in states)
        deaf = not any(int(flags, 16) & INTERRUPTS_ON for _, _, flags, *_ in states)
        still = len({state[1] for state in states}) == 1
        if working and (deaf or still):
            why = "interrupts off" if deaf else "one address"
            stuck.append(f"processor {number} at {address}, {why}")
    return stuck


def look(folder: Path) -> None:
    """Picture each VM's screen and say which ones have frozen."""
    monitors = sorted(folder.glob("*.sock"))
    readings: dict[Path, list[str]] = {monitor: [] for monitor in monitors}
    for reading in range(3):
        if reading:
            time.sleep(25)
        for monitor in monitors:
            try:
                ask(monitor, f"screendump {monitor.with_suffix('')}-{reading}.ppm")
                readings[monitor].append(ask(monitor, "info registers -a"))
            except OSError as error:
                print(f"{monitor.stem} doesn't answer: {error}")
    for monitor, said in readings.items():
        for reading in said:
            print(monitor.stem, *PROCESSOR.findall(reading))
        stuck = frozen(said) if len(said) == 3 else []
        if stuck:
            print(f"::error title=The VM {monitor.stem} froze::{'. '.join(stuck)}")


def start_all(given: argparse.Namespace) -> None:
    """Prepare and start each VM, then wait for them all."""
    public_key = given.key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    disks = {}
    for name, number in (vm.split(":") for vm in given.vms):
        address = f"10.99.0.{number}"
        first = FIRST_START.substitute(
            address=address, gateway=GATEWAY, dns=given.dns, key=public_key
        )
        answers = UNATTEND.substitute(name=name, password=os.environ["VM_PASSWORD"])
        files = {
            "Windows/Panther/unattend.xml": answers,
            "Windows/Setup/Scripts/first.ps1": first,
            "Windows/Setup/Scripts/SetupComplete.cmd": SETUP_COMPLETE,
        }
        disk = disks[address] = given.folder / f"{name}.qcow2"
        prepare(disk, given.image, files)
        start(disk, int(number), given.memory, given.cores)
    for address, disk in disks.items():
        wait_for_ssh(address, given.key, disk, minutes=12)


def main() -> None:
    """Start VMs, look at the ones in a folder or keep their logs."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    logs = commands.add_parser("logs", help="power every VM off and keep its logs")
    logs.add_argument("--folder", type=Path, required=True)
    screens = commands.add_parser("look", help="picture the VMs, name frozen ones")
    screens.add_argument("--folder", type=Path, required=True)
    begin = commands.add_parser("start", help="start VMs and wait for them")
    begin.add_argument("vms", nargs="+", help="name:number, its address's end")
    begin.add_argument("--image", type=Path, required=True)
    begin.add_argument("--folder", type=Path, required=True)
    begin.add_argument("--key", type=Path, required=True, help="the private key")
    begin.add_argument("--dns", required=True, help="the domain controller's address")
    begin.add_argument("--memory", type=int, default=5)
    begin.add_argument("--cores", type=int, default=2)
    given = parser.parse_args()
    if given.command == "start":
        start_all(given)
        return
    if given.command == "look":
        look(given.folder)
        return
    failed = []
    for disk in sorted(given.folder.glob("*.qcow2")):
        if disk.with_name(f"{disk.stem}-logs").exists():
            continue
        try:
            keep_logs(disk)
        except (OSError, RuntimeError) as error:
            failed.append(f"{disk.stem}: {error}")
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    main()
