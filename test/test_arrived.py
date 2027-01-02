"""Tests for how the arrival test reads the two collectors."""

import json
from collections.abc import Mapping
from typing import Any

import pytest

from arrived import Event, differing, landed, missing, twice

SENDER = {"sign_in": "kerberos", "host": "SRV1.corp.example.com"}
CASES = [
    {"what": "a task", "log": "Security", "ids": [4698, 4699]},
    {"what": "a rule", "log": "Firewall", "any": [2004, 2097]},
]


def event(record: int, *, number: int = 4698, log: str = "Security") -> Event:
    """Return an event the sender made. The comparison ignores one with no mark."""
    return Event(log=log, id=number, record=record, marked=True)


def line(sender: Mapping[str, Any] = SENDER, **changed: Any) -> str:
    """Return a record as dfe-receiver writes it."""
    winlog = {
        "computer_name": "srv1.corp.example.com",
        "channel": "Security",
        "event_id": "4698",
        "record_id": "7",
    }
    record = {"winlog": winlog, "wec": sender, "message": "<Event>mark</Event>"}
    return json.dumps(record | changed)


def test_a_record_is_read_as_its_event() -> None:
    assert landed([line()], "srv1.corp.example.com", "mark") == [event(7)]
    assert landed([line()], "srv2.corp.example.com", "mark") == []
    assert not landed([line()], "srv1.corp.example.com", "other")[0].marked
    check = json.loads(line())
    check["winlog"]["channel"] = "HyperI-Compliance"
    assert landed([json.dumps(check)], "srv1.corp.example.com", "other")[0].marked


@pytest.mark.parametrize(
    ("record", "said"),
    [
        (line({**SENDER, "parse_error": "no System element"}), "couldn't read"),
        (line(winlog=None), "isn't a Windows event"),
        (line({"host": "srv1.corp.example.com"}), "isn't a Windows event"),
        (line({**SENDER, "host": "srv9.corp.example.com"}), "another sender"),
        (line({**SENDER, "sign_in": "certificate"}), "another sender"),
    ],
)
def test_a_record_that_is_wrong_stops_the_test(record: str, said: str) -> None:
    with pytest.raises(SystemExit, match=said):
        landed([record], "srv1.corp.example.com", "mark")


def test_a_case_needs_all_of_its_ids_or_any_of_them() -> None:
    task = [event(1), event(2, number=4699)]
    rule = [event(1, number=2097, log="Firewall")]
    assert missing(CASES, [*task, *rule]) == []
    assert missing(CASES, [task[0], *rule]) == ["a task"]
    assert missing(CASES, task) == ["a rule"]


def test_a_repeat_counts_from_the_first_marked_event_on() -> None:
    old = Event(log="Security", id=4624, record=3, marked=False)
    new = Event(log="Security", id=4624, record=9, marked=False)
    assert twice([old, old, event(5), new, new]) == [new]
    assert twice([event(5), event(5)]) == [event(5)]
    subscribed = Event(log="Security", id=111, record=None, marked=False)
    assert twice([event(5), subscribed, subscribed]) == []


def test_the_places_differ_by_the_marked_events_alone() -> None:
    unmarked = Event(log="Security", id=4624, record=3, marked=False)
    assert differing([event(5), unmarked], [event(5)]) == set()
    assert differing([event(5)], [event(6)]) == {event(5), event(6)}
