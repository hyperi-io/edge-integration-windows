"""The WEF event selections and the audit policy in wef/ are well-formed.

Windows loads neither file here. These checks catch what an import would reject
or misread: broken XML, a query with no channel, and an audit policy row whose
setting value contradicts its inclusion setting.
"""

import csv
import itertools
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import wef_build

WEF = Path(__file__).parent.parent / "wef"
SELECTIONS = sorted(WEF.glob("*.xml"))
AUDIT_POLICY = WEF / "hyperi-windows-audit-policy.csv"

# The columns `auditpol /backup` writes and Group Policy imports.
AUDIT_COLUMNS = [
    "Machine Name",
    "Policy Target",
    "Subcategory",
    "Subcategory GUID",
    "Inclusion Setting",
    "Exclusion Setting",
    "Setting Value",
]
# Inclusion Setting is the label, Setting Value the bitmask Windows applies.
SETTING_VALUES = {
    "No Auditing": "0",
    "Success": "1",
    "Failure": "2",
    "Success and Failure": "3",
}
GUID = re.compile(r"\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}")


def audit_rows() -> list[dict[str, str]]:
    """Return the audit policy rows keyed by column name."""
    with AUDIT_POLICY.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_selections_exist() -> None:
    assert SELECTIONS, f"no event selections in {WEF}"


@pytest.mark.parametrize("path", SELECTIONS, ids=lambda p: p.name)
def test_selection_is_a_query_list(path: Path) -> None:
    root = ET.parse(path).getroot()
    assert root.tag == "QueryList"
    queries = list(root)
    assert queries, "empty QueryList"
    for query in queries:
        where = f"Query Id={query.get('Id')!r}"
        assert query.tag == "Query", f"unexpected <{query.tag}> under QueryList"
        assert (query.get("Id") or "").isdigit(), f"{where}: Id is not a number"
        assert query.get("Path"), f"{where}: no Path"
        assert len(query), f"{where}: no Select"
        for rule in query:
            assert rule.tag in ("Select", "Suppress"), f"{where}: <{rule.tag}>"
            assert rule.get("Path"), f"{where}: <{rule.tag}> has no Path"
            assert (rule.text or "").strip(), f"{where}: empty <{rule.tag}>"


def test_audit_policy_columns() -> None:
    with AUDIT_POLICY.open(encoding="utf-8", newline="") as handle:
        assert next(csv.reader(handle)) == AUDIT_COLUMNS
    assert audit_rows(), "no subcategories"


@pytest.mark.parametrize("row", audit_rows(), ids=lambda r: r["Subcategory"])
def test_audit_policy_row(row: dict[str, str]) -> None:
    assert row["Policy Target"] == "System"
    assert GUID.fullmatch(row["Subcategory GUID"])
    assert row["Setting Value"] == SETTING_VALUES.get(row["Inclusion Setting"])


def test_audit_policy_subcategories_are_unique() -> None:
    guids = [row["Subcategory GUID"] for row in audit_rows()]
    assert len(guids) == len(set(guids))


@pytest.mark.parametrize("path", SELECTIONS, ids=lambda p: p.name)
def test_selection_ids_and_selects_are_unique(path: Path) -> None:
    # Readers such as the native agent key on the Id, and a repeated select
    # forwards the same event twice.
    root = ET.parse(path).getroot()
    ids = [query.get("Id") for query in root]
    assert len(ids) == len(set(ids)), "duplicate Query Id"
    selects = [
        (rule.get("Path"), " ".join((rule.text or "").split()))
        for query in root
        for rule in query
        if rule.tag == "Select"
    ]
    assert len(selects) == len(set(selects)), "a Select appears twice"
    # A select on event ids owns those ids on its channel, at each level it takes. A
    # provider or EventData filter narrows a select, so those may overlap.
    owner: dict[tuple[str | None, int, int], str | None] = {}
    for query in root:
        for rule in query:
            text = rule.text or ""
            narrowed = any(word in text for word in ("Provider", "EventData"))
            if rule.tag != "Select" or narrowed:
                continue
            for event, level in itertools.product(event_ids(text) or (), levels(text)):
                key = (rule.get("Path"), event, level)
                first = owner.setdefault(key, query.get("Id"))
                assert first == query.get("Id"), (
                    f"{key} in queries {first} and {query.get('Id')}"
                )


@pytest.mark.parametrize("path", SELECTIONS, ids=lambda p: p.name)
def test_no_filter_names_an_account(path: Path) -> None:
    # Windows translates built-in account names. A SID is the same in every language.
    named = r"@Name=['\"]\w*(?:User|Group|Account|Member)Name['\"]\]\s*!?="
    # A field by its position can hold a name. APPCRASH is a kind of error report.
    placed = r"Data\[\d+\]\s*!?=\s*['\"](?!S-1-|[\d%]|APPCRASH['\"])"
    rules = [
        r.text or "" for r in ET.parse(path).iter() if r.tag in ("Select", "Suppress")
    ]
    assert rules
    assert [rule for rule in rules if re.search(f"{named}|{placed}", rule)] == []


def query_ids(path: Path) -> set[str]:
    return {query.get("Id") or "" for query in ET.parse(path).getroot()}


def test_level_files_match_the_source() -> None:
    for path, text in wef_build.outputs().items():
        assert path.read_text(encoding="utf-8") == text, (
            f"{path.name}: run test/wef_build.py"
        )


def test_every_source_query_has_a_level_or_overlay() -> None:
    names = {name for _, name, _ in wef_build.queries()}
    assert names <= {*wef_build.LEVELS, *wef_build.OVERLAYS}


@pytest.mark.parametrize(
    ("query", "error"),
    [
        ('  <Query Id="0" Path="System">\n', "untagged"),
        (
            '  <Query Id="0" Path="System">\n    <!-- level: low -->\n'
            "    <!-- level: high -->\n",
            "tagged twice",
        ),
        ('  <Query Path="System" Id="0">\n    <!-- level: low -->\n', "queries read"),
    ],
)
def test_a_malformed_query_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str, error: str
) -> None:
    source = tmp_path / "queries.xml"
    source.write_text(
        f'<QueryList>\n{query}    <Select Path="System">*</Select>\n  </Query>\n'
        "</QueryList>\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(wef_build, "SOURCE", source)
    with pytest.raises(ValueError, match=error):
        wef_build.queries()


def event_ids(condition: str) -> set[int] | None:
    """Return the event ids a query's filter names, or None where it names none."""
    found = {int(n) for n in re.findall(r"EventID\s*=\s*(\d+)", condition)}
    ranges = re.findall(r"EventID\s*>=\s*(\d+) and EventID\s*<=\s*(\d+)", condition)
    for low, high in ranges:
        found.update(range(int(low), int(high) + 1))
    return found or None


def levels(condition: str) -> set[int]:
    """Return the event levels a query's filter takes."""
    every = set(range(6))
    named = {int(n) for n in re.findall(r"Level\s*=\s*(\d)", condition)}
    return (named or every) - {
        int(n) for n in re.findall(r"Level\s*!=\s*(\d)", condition)
    }


def providers(condition: str) -> set[str]:
    """Return the providers a query's filter names, in lower case."""
    named = " ".join(re.findall(r"Provider\[(.*?)\]", condition))
    names = re.findall(r"""@Name\s*=\s*['"]([^'"]+)""", named)
    return {name.casefold() for name in names}


def selects(condition: str, provider: str, event: int) -> bool:
    """Return whether a query's filter takes an event id from a provider."""
    named, ids = providers(condition), event_ids(condition)
    return (not named or provider.casefold() in named) and (ids is None or event in ids)


@pytest.mark.parametrize(
    ("condition", "provider", "event", "taken"),
    [
        ("*", "", 1, True),
        ("*[System[(EventID=1 or EventID = 2)]]", "", 2, True),
        ("*[System[(EventID=1 or EventID = 2)]]", "", 12, False),
        ("*[System[(EventID >= 5 and EventID <= 7)]]", "", 7, True),
        ("*[System[(EventID >= 5 and EventID <= 7)]]", "", 8, False),
        ("*[System[Provider[@Name='a']]]", "A", 9, True),
        ('*[System[Provider[@Name="a"]]]', "a", 9, True),
        ("*[System[Provider[@Name='a' or @Name='b']]]", "b", 9, True),
        ("*[System[Provider[@Name='a']]]", "c", 9, False),
        ("*[System[Provider[@Name='a']]]", "", 9, False),
        ("*[System[Provider[@Name='a'] and (EventID=1)]]", "a", 2, False),
    ],
)
def test_selects(condition: str, provider: str, event: int, taken: bool) -> None:
    assert selects(condition, provider, event) is taken


def test_every_security_event_selected_is_audited() -> None:
    # Group policy clears a host's own audit settings before it applies ours, so an
    # event whose subcategory has no row here is never written.
    table = tomllib.loads(
        Path(__file__).with_name("audit_subcategories.toml").read_text(encoding="utf-8")
    )
    audited = {
        row["Subcategory"].removeprefix("Audit "): row["Inclusion Setting"]
        for row in audit_rows()
    }
    assert table["needs"].keys() <= table["events"].keys()
    for name in table["events"]:
        needed = table["needs"].get(name, "Success").split(" and ")
        assert set(needed) <= set(audited.get(name, "").split(" and ")), name
    selected: set[int] = set()
    for select in ET.parse(WEF / "hyperi-wef-queries.xml").getroot().iter("Select"):
        if select.get("Path") == "Security":
            selected |= event_ids(select.text or "") or set()
    # The event log service writes 1100 and 1102, and SQL Server 33205.
    selected -= {1100, 1102, 33205}
    listed = set().union(*table["events"].values())
    assert selected == listed, "update test/audit_subcategories.toml with the queries"


def test_attack_lookup_rows_are_events_a_query_selects() -> None:
    root = ET.parse(WEF / "hyperi-wef-queries.xml").getroot()
    queries = [(s.get("Path"), s.text or "") for s in root.iter("Select")]
    with (WEF / "hyperi-wef-attack.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    for row in rows:
        event, provider = int(row["event_id"]), row["provider"]
        on_channel = [text for path, text in queries if path == row["channel"]]
        assert any(selects(text, provider, event) for text in on_channel), row
        named = set().union(*(providers(text) for text in on_channel))
        assert not provider or provider.casefold() in named, f"no query names {row}"


@pytest.mark.parametrize(("lower", "higher"), [("low", "medium"), ("medium", "high")])
def test_each_level_holds_the_one_below(lower: str, higher: str) -> None:
    below = query_ids(WEF / f"hyperi-wef-{lower}.xml")
    above = query_ids(WEF / f"hyperi-wef-{higher}.xml")
    assert below < above


def test_the_flow_test_marker_is_in_every_level() -> None:
    low = ET.parse(WEF / "hyperi-wef-low.xml").getroot()
    selects = " ".join((rule.text or "") for query in low for rule in query)
    assert "HyperI-WEF-Test" in selects
