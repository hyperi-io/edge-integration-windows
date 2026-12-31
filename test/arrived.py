"""Check that one host's events reached the Windows collector and dfe-receiver.

It writes the events of cases.json on the host, waits until each is at both, then checks
that neither has an event twice.
"""

import argparse
import json
import subprocess
import sys
import time
import uuid
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).parent / "arrival"
FOLDER = "C:\\arrival"
KAFKA = (
    *("docker", "compose", "-f", str(HERE / "compose.yaml"), "exec", "-T", "kafka"),
    *("/opt/kafka/bin/kafka-console-consumer.sh", "--from-beginning"),
    *("--bootstrap-server", "localhost:9092", "--timeout-ms", "5000"),
)


@dataclass(frozen=True, slots=True)
class Event:
    """One event as a collector holds it.

    Attributes:
        log: The log it was written to.
        id: Its event id.
        record: Its number in that log.
        marked: Whether it has this run's marker.
    """

    log: str
    id: int
    record: int
    marked: bool


def output(*command: str) -> str:
    """Return what a command printed, and stop where it failed."""
    result = subprocess.run(
        command, capture_output=True, encoding="utf-8", errors="replace", check=False
    )
    if result.returncode:
        raise SystemExit(f"{command[0]} exited {result.returncode}: {result.stderr}")
    return result.stdout


def windows(given: argparse.Namespace, address: str, script: str) -> str:
    """Run one of this folder's scripts on a VM and return what it printed."""
    return output(
        *("ssh", "-i", given.key, "-o", "BatchMode=yes"),
        *("-o", "StrictHostKeyChecking=accept-new"),
        *("-o", f"UserKnownHostsFile={given.key}_hosts"),
        f"Administrator@{address}",
        f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File {FOLDER}\\{script}",
    )


def at_collector(given: argparse.Namespace, marker: str) -> list[Event]:
    """Return the host's events in ForwardedEvents."""
    script = f"Get-Arrived.ps1 -Computer {given.computer} -Marker {marker}"
    lines = windows(given, given.collector, script).splitlines()
    return [Event(**json.loads(line)) for line in lines if line.startswith("{")]


def at_receiver(given: argparse.Namespace, marker: str) -> list[Event]:
    """Return the host's events in the topics dfe-receiver writes.

    Raises:
        SystemExit: If a record lacks what every one has to say.
    """
    events = []
    for line in output(*KAFKA, "--include", ".*_land").splitlines():
        record = json.loads(line)
        winlog, sender = record["winlog"], record["wec"]
        if winlog["computer_name"].lower() != given.computer:
            continue
        if sender["sign_in"] != "kerberos" or sender["host"].lower() != given.computer:
            raise SystemExit(f"An event from another sender than its host: {sender}")
        if "parse_error" in sender:
            raise SystemExit(f"dfe-receiver couldn't read an event: {line}")
        events.append(
            Event(
                log=winlog["channel"],
                id=int(winlog["event_id"]),
                record=int(winlog["record_id"]),
                marked=marker in record["message"],
            )
        )
    return events


def missing(cases: list[dict], events: Iterable[Event]) -> list[str]:
    """Return the cases with no marked event of an id they need."""
    marked = {(event.log, event.id) for event in events if event.marked}
    absent = []
    for case in cases:
        found = [(case["log"], number) in marked for number in case.get("ids", [])]
        any_of = [(case["log"], number) in marked for number in case.get("any", [])]
        if not all(found) or (any_of and not any(any_of)):
            absent.append(case["what"])
    return absent


def twice(events: list[Event]) -> list[Event]:
    """Return the events that are there more than once."""
    return [event for event, times in Counter(events).items() if times > 1]


def main() -> None:
    """Write the events, wait for them and compare the two places."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="the sender's address")
    parser.add_argument("--computer", required=True, help="its full name")
    parser.add_argument("--collector", required=True, help="the collector's address")
    parser.add_argument("--key", required=True)
    parser.add_argument("--minutes", type=int, default=10)
    given = parser.parse_args()
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    marker = f"t{uuid.uuid4().hex[:11]}"
    windows(given, given.host, f"Write-Case.ps1 -Marker {marker}")
    places = {"The Windows collector": at_collector, "dfe-receiver": at_receiver}
    deadline = time.monotonic() + given.minutes * 60
    began = time.monotonic()
    waiting = dict(places)
    while waiting and time.monotonic() < deadline:
        for place, read in list(waiting.items()):
            if not missing(cases, read(given, marker)):
                print(f"{place} has them all after {time.monotonic() - began:.0f} s")
                del waiting[place]
        time.sleep(5)
    # A repeat comes with a later batch.
    time.sleep(60)
    wrong = False
    for place, read in places.items():
        events = read(given, marker)
        print(f"{place}: {len(events)} events from {given.computer}")
        for event, times in Counter(events).items():
            if event.marked:
                print(f"  {event.log} {event.id}, record {event.record}: {times}")
        if absent := missing(cases, events):
            print(f"{place} never got: {', '.join(absent)}")
            wrong = True
        if repeated := twice(events):
            print(f"{place} got {len(repeated)} events twice, such as {repeated[0]}")
            wrong = True
    if letters := output(*KAFKA, "--topic", "dfe_receiver_dlq").splitlines():
        print(f"dfe-receiver set {len(letters)} events aside, such as {letters[0]}")
        wrong = True
    sys.exit(wrong)


if __name__ == "__main__":
    main()
