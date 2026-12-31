"""Boot throwaway Windows Server VMs under KVM from Microsoft's evaluation disk image.

Each VM is an overlay on the image, so it needs only the space it writes. Its first
start sets the name and the Administrator password and opens OpenSSH to one key. The
VMs share a network of their own beside the one with the internet.
"""

import argparse
import os
import subprocess
import tempfile
import time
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
$$lan = Get-NetAdapter | Where-Object { ($$_.MacAddress -replace '-', ':') -eq '$mac' }
New-NetIPAddress -InterfaceIndex $$lan.ifIndex -IPAddress $address -PrefixLength 24
if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
}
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
OVMF = Path("/usr/share/OVMF")


def run(*command: str | Path) -> str:
    """Run a command, stop on a failure and return what it printed."""
    line = [str(part) for part in command]
    return subprocess.run(line, check=True, capture_output=True, text=True).stdout


def windows_partition() -> str:
    """Return the largest partition of the attached disk, which holds Windows."""
    rows = run("lsblk", "-bnro", "NAME,SIZE,TYPE", "/dev/nbd0").splitlines()
    parts = [row.split() for row in rows if row.endswith("part")]
    return "/dev/" + max(parts, key=lambda part: int(part[1]))[0]


def prepare(disk: Path, image: Path, files: dict[str, str]) -> None:
    """Make the overlay and write the first start's files into it."""
    run(
        *("qemu-img", "create", "-q", "-f", "qcow2"),
        *("-F", "vhdx", "-b", image.resolve(), disk),
    )
    run("modprobe", "nbd", "max_part=16")
    run("qemu-nbd", "--connect=/dev/nbd0", disk)
    try:
        run("udevadm", "settle")
        run("partprobe", "/dev/nbd0")
        run("udevadm", "settle")
        with tempfile.TemporaryDirectory() as mount:
            run("mount", "-t", "ntfs-3g", windows_partition(), mount)
            try:
                for name, text in files.items():
                    path = Path(mount) / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
            finally:
                run("umount", mount)
    finally:
        run("qemu-nbd", "--disconnect", "/dev/nbd0")


def start(disk: Path, mac: str, port: int, memory: int, cores: int) -> None:
    """Start the VM in the background, with SSH on a port of this host."""
    variables = disk.with_suffix(".vars.fd")
    variables.write_bytes((OVMF / "OVMF_VARS_4M.fd").read_bytes())
    code = OVMF / "OVMF_CODE_4M.fd"
    run(
        *("qemu-system-x86_64", "-machine", "q35,accel=kvm"),
        *("-cpu", "host", "-smp", str(cores), "-m", f"{memory}G"),
        *("-drive", f"if=pflash,format=raw,readonly=on,file={code}"),
        *("-drive", f"if=pflash,format=raw,file={variables}"),
        *("-device", "ich9-ahci,id=ahci"),
        *("-drive", f"id=disk,if=none,format=qcow2,cache=unsafe,file={disk}"),
        *("-device", "ide-hd,drive=disk,bus=ahci.0"),
        *("-netdev", f"user,id=wan,hostfwd=tcp:127.0.0.1:{port}-:22"),
        *("-device", "e1000e,netdev=wan"),
        *("-netdev", "socket,id=lan,mcast=230.0.0.1:12340"),
        *("-device", f"e1000e,netdev=lan,mac={mac}"),
        *("-display", "none", "-vga", "std", "-daemonize"),
        *("-monitor", f"unix:{disk.with_suffix('.sock')},server,nowait"),
    )


def wait_for_ssh(port: int, key: Path, minutes: int) -> None:
    """Wait until the VM runs a command over SSH.

    Raises:
        SystemExit: If it doesn't in time.
    """
    command = [
        *("ssh", "-i", str(key), "-p", str(port)),
        *("-o", "BatchMode=yes", "-o", "ConnectTimeout=5"),
        *("-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"),
        *("Administrator@127.0.0.1", "hostname"),
    ]
    began = time.monotonic()
    while time.monotonic() - began < minutes * 60:
        answer = subprocess.run(command, capture_output=True, text=True, check=False)
        if answer.returncode == 0:
            seconds = time.monotonic() - began
            print(f"{answer.stdout.strip()} answers after {seconds:.0f} s")
            return
        time.sleep(5)
    raise SystemExit(f"No SSH on port {port} after {minutes} minutes: {answer.stderr}")


def main() -> None:
    """Prepare and start one VM, then wait for it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True, help="the private key")
    parser.add_argument("--number", type=int, required=True, help="its address's end")
    parser.add_argument("--memory", type=int, default=5)
    parser.add_argument("--cores", type=int, default=2)
    given = parser.parse_args()
    mac = f"52:54:00:00:00:{given.number:02X}"
    port = 2200 + given.number
    disk = given.folder / f"{given.name}.qcow2"
    first = FIRST_START.substitute(
        mac=mac,
        address=f"10.99.0.{given.number}",
        key=given.key.with_suffix(".pub").read_text(encoding="utf-8").strip(),
    )
    answers = UNATTEND.substitute(name=given.name, password=os.environ["VM_PASSWORD"])
    files = {
        "Windows/Panther/unattend.xml": answers,
        "Windows/Setup/Scripts/first.ps1": first,
        "Windows/Setup/Scripts/SetupComplete.cmd": SETUP_COMPLETE,
    }
    prepare(disk, given.image, files)
    start(disk, mac, port, given.memory, given.cores)
    wait_for_ssh(port, given.key, minutes=20)


if __name__ == "__main__":
    main()
