"""Tests how a frozen test VM is told from a busy one."""

import socket
import threading
from pathlib import Path

import pytest

from windows_vm import ask, frozen

IDLE = "fffff80182c6df1f 00040282 0 1"
PROGRAM = "00007ffc3a83baf0 00000202 3 0"


def registers(*processors: str) -> str:
    """Return what QEMU prints for processors, each an address, flags, ring and halt."""
    text = ""
    for number, state in enumerate(processors):
        address, flags, ring, halted = state.split()
        text += (
            f"CPU#{number}\r\nRAX=0 RBX=0\r\nRIP={address} RFL={flags} [--S---C] "
            f"CPL={ring} II=0 A20=1 SMM=0 HLT={halted}\r\nES =0000\r\n"
        )
    return text


@pytest.mark.parametrize(
    ("first", "said"),
    [
        pytest.param(
            [
                "ffffd686b742350f 00040183 0 0",
                "ffffd686b740290b 00040083 0 0",
                "ffffd686b740290b 00040083 0 0",
            ],
            ["processor 0 at ffffd686b742350f, interrupts off"],
            id="interrupts off while it moves about",
        ),
        pytest.param(
            ["fffff80791a0911c 00000202 0 0"] * 3,
            ["processor 0 at fffff80791a0911c, one address"],
            id="interrupts on at one address",
        ),
        pytest.param([IDLE] * 3, [], id="idle"),
        pytest.param([PROGRAM] * 3, [], id="a program in a loop"),
        pytest.param(
            [
                "fffff804adc30f41 00040282 0 0",
                "fffff804ae06df1f 00040286 0 0",
                "fffff8043b290003 00040246 0 0",
            ],
            [],
            id="busy in the kernel",
        ),
        pytest.param(
            ["fffff80791a0911c 00000202 0 0"] * 2 + [IDLE],
            [],
            id="idle by the last reading",
        ),
    ],
)
def test_a_frozen_processor_is_named(first: list[str], said: list[str]) -> None:
    assert frozen([registers(state, IDLE) for state in first]) == said


def test_a_processor_in_32_bit_code_hides_no_other() -> None:
    stuck = "fffff80791a0911c 00000202 0 0"
    reading = registers(IDLE, stuck).replace("RIP", "EIP", 1)
    assert frozen([reading] * 3) == ["processor 1 at fffff80791a0911c, one address"]


def test_the_monitor_answers_past_its_greeting(tmp_path: Path) -> None:
    path = tmp_path / "vm.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()

        def monitor() -> None:
            line, _ = server.accept()
            with line:
                line.sendall(b"QEMU 8.2 monitor\r\n(qemu) ")
                assert line.recv(100) == b"info status\n"
                line.sendall(b"info status\r\nVM status: ")
                line.sendall(b"running\r\n(qemu) ")

        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        assert "VM status: running" in ask(path, "info status")
        thread.join(timeout=5)


def test_a_monitor_that_closes_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "vm.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()
        threading.Thread(target=lambda: server.accept()[0].close(), daemon=True).start()
        # A broken pipe where it closes before the first write.
        with pytest.raises(ConnectionError):
            ask(path, "info status")
