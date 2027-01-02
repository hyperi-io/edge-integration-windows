"""The WEF event selections and the audit policy in wef/ are well-formed.

Windows loads neither file here. These checks catch what an import would reject
or misread: broken XML, a query with no channel, and an audit policy row whose
setting value contradicts its inclusion setting.
"""

import csv
import itertools
import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

import profile_names
import wef_build

ROOT = Path(__file__).parent.parent
WEF = ROOT / "wef"
SELECTIONS = sorted(WEF.glob("*.xml"))
AUDIT_POLICY = WEF / "hyperi-windows-audit-policy.csv"
AUDIT_POLICIES = sorted(WEF.glob("hyperi-windows-audit-policy*.csv"))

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


def audit_rows(policy: Path = AUDIT_POLICY) -> list[dict[str, str]]:
    """Return an audit policy's rows keyed by column name."""
    with policy.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_the_group_policies_know_which_profiles_send_script_text() -> None:
    named = json.loads((WEF / "hyperi-profiles.json").read_text(encoding="utf-8"))
    sent = {
        path.stem.removeprefix("hyperi-wef-")
        for path in SELECTIONS
        if 'Path="Microsoft-Windows-PowerShell/Operational"' in path.read_text("utf-8")
        and '<Query Id="118"' in path.read_text("utf-8")
    }
    wanted = {name for name, lists in named["profiles"].items() if sent & {*lists}}
    wanted |= sent & {*named["levels"]}
    script = (WEF / "New-HyperiWefGpo.ps1").read_text(encoding="utf-8-sig")
    line = re.search(r"^\$writesScripts = (.+)$", script, re.MULTILINE)
    assert line
    assert {*re.findall(r"'([^']+)'", line[1])} == wanted
    role = ROOT / "ansible/roles/hyperi_wef_gpo/vars/main.yml"
    held = yaml.safe_load(role.read_text(encoding="utf-8"))
    assert {*held["hyperi_wef_gpo_scripts"]} == wanted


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


@pytest.mark.parametrize("policy", AUDIT_POLICIES, ids=lambda p: p.stem)
def test_audit_policy(policy: Path) -> None:
    with policy.open(encoding="utf-8", newline="") as handle:
        assert next(csv.reader(handle)) == AUDIT_COLUMNS
    rows = audit_rows(policy)
    guids = [row["Subcategory GUID"] for row in rows]
    assert guids, "no subcategories"
    assert len(guids) == len(set(guids))
    for row in rows:
        assert row["Policy Target"] == "System", row
        assert GUID.fullmatch(row["Subcategory GUID"]), row
        assert row["Setting Value"] == SETTING_VALUES.get(row["Inclusion Setting"]), row


def test_compliance_takes_no_audit_setting_away() -> None:
    held = {row["Subcategory GUID"]: row for row in audit_rows()}
    for row in audit_rows(WEF / "hyperi-windows-audit-policy-compliance.csv"):
        if row["Subcategory GUID"] in held:
            less = int(held[row["Subcategory GUID"]]["Setting Value"])
            assert int(row["Setting Value"]) & less == less, row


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


def test_every_query_is_in_a_file() -> None:
    held = {rule["id"] for rules in wef_build.lists().values() for rule in rules}
    rules = wef_build.queries()
    assert held == {rule["id"] for rule in rules}
    # The collector's installer knows a query by its number, whichever file has it.
    assert len({rule["query_id"] for rule in rules}) == len(rules)


def test_a_list_is_there_for_each_name_that_has_one() -> None:
    names = json.loads((WEF / "hyperi-profiles.json").read_text(encoding="utf-8"))
    brought = {name for lists in names["profiles"].values() for name in lists}
    levels = {*names["levels"], *(f"no-sysmon-{level}" for level in names["levels"])}
    assert brought | levels | {"script-blocks"} == {
        path.stem[len("hyperi-wef-") :]
        for path in SELECTIONS
        # A site's own list has no such line.
        if "Generated by test/wef_build.py" in path.read_text(encoding="utf-8")
    }


def test_a_name_brings_what_the_shared_rules_say() -> None:
    names = json.loads((WEF / "hyperi-profiles.json").read_text(encoding="utf-8"))
    brings = {
        name: {id_ for one in lists for id_ in query_ids(WEF / f"hyperi-wef-{one}.xml")}
        for name, lists in names["profiles"].items()
    }
    for service in profile_names.shared("services"):
        mine = {service["id"], *service["overlays"]}
        wanted = {
            str(rule["query_id"])
            for rule in wef_build.queries()
            if "windows" in service["on"] and mine & {*rule["collect"]}
        }
        assert brings[service["id"]] == wanted, service["id"]
        for overlay in service["overlays"]:
            assert brings[overlay] >= wanted, f"{overlay} without {service['id']}"


@pytest.mark.parametrize(
    ("kind", "file", "error"),
    [
        ("noise", {"format": 2, "rules": []}, "format 2"),
        ("collect", {"format": 1, "rules": [{"id": "a", "until": 1}]}, "until"),
        (
            "noise",
            {"format": 1, "rules": [{"id": "a", "match": [{"prefix": "b"}]}]},
            "prefix",
        ),
        (
            "collect",
            {"format": 1, "rules": [{"id": "a", "select": [{"unless": "b"}]}]},
            "unless",
        ),
        (
            "collect",
            {"format": 1, "rules": [{"id": "a", "suppress": [{"until": "b"}]}]},
            "until",
        ),
    ],
)
def test_a_rule_the_build_cannot_write_stops_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, file: dict, error: str
) -> None:
    path = tmp_path / "rules" / kind / "windows.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(file), encoding="utf-8")
    monkeypatch.setattr(wef_build, "SHARED", tmp_path)
    with pytest.raises(ValueError, match=error):
        wef_build.rules(kind)


def test_a_label_may_give_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    label = {"id": "a", "channel": "c", "label": {}, "why": "b"}
    path = tmp_path / "rules" / "labels" / "windows.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"format": 1, "rules": [label]}), encoding="utf-8")
    monkeypatch.setattr(wef_build, "SHARED", tmp_path)
    assert [rule["why"] for rule in wef_build.rules("labels")] == ["b"]


SYSTEM_SID = "S-1-5-18"


@pytest.mark.parametrize(
    ("changes", "xpath"),
    [
        (
            {"match": [{"field": "TargetUserSid", "equals": SYSTEM_SID}]},
            "*[System[(EventID=4624 or EventID=4634)]]"
            ' and *[EventData[Data[@Name="TargetUserSid"]="S-1-5-18"]]',
        ),
        (
            {
                "provider": "A",
                "event_ids": [1],
                "match": [
                    {"field": "UserID", "equals": [SYSTEM_SID, "S-1-5-19"]},
                    {"field": "ServiceName", "equals": "b", "not": True},
                ],
            },
            '*[System[Provider[@Name="A"] and (EventID=1)]]'
            ' and *[System[Security[@UserID="S-1-5-18"] or'
            ' Security[@UserID="S-1-5-19"]]]'
            ' and *[EventData[Data[@Name="ServiceName"]!="b" and'
            ' Data[@Name="ServiceName"]!=""]]',
        ),
    ],
)
def test_a_noise_drop_is_a_filter_windows_reads(changes: dict, xpath: str) -> None:
    assert wef_build.suppress_xpath({"event_ids": [4624, 4634], **changes}) == xpath


@pytest.mark.parametrize(
    "changes",
    [
        {"provider": 'A"B', "match": []},
        {"match": [{"field": "ServiceName", "equals": 'a"b'}]},
        {"match": [{"field": "ServiceName", "equals": ["a", '"']}]},
    ],
)
def test_a_noise_drop_with_a_double_quote_stops_the_build(changes: dict) -> None:
    with pytest.raises(ValueError, match="an XPath value"):
        wef_build.suppress_xpath({"event_ids": [1], **changes})


def test_a_noise_drop_is_in_each_query_on_its_log_unless_it_is_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutil.copytree(ROOT / "shared" / "rules", tmp_path / "rules")
    drop = {
        "channel": "security",
        "event_ids": [4624],
        "match": [{"field": "TargetUserSid", "equals": SYSTEM_SID}],
    }
    rules = [{"id": "win-live", **drop}, {"id": "win-held", **drop}]
    (tmp_path / "rules" / "noise" / "windows.json").write_text(
        json.dumps({"format": 1, "rules": rules}), encoding="utf-8"
    )
    (tmp_path / "pin.json").write_text('{"hold": ["win-held"]}', encoding="utf-8")
    monkeypatch.setattr(wef_build, "SHARED", tmp_path)
    text = wef_build.suppress_xpath(drop)
    marked = '<!-- noise win-live -->\n    <Suppress Path="Security">'
    on_log = 0
    for file, xml in wef_build.outputs().items():
        if file.suffix != ".xml":
            continue
        assert "win-held" not in xml
        queries = [
            query
            for query in ET.fromstring(xml)
            if any(select.get("Path") == "Security" for select in query.iter("Select"))
        ]
        assert xml.count(marked) == len(queries), file.name
        for query in queries:
            assert text in [rule.text for rule in query.iter("Suppress")]
        on_log += len(queries)
    assert on_log


@pytest.mark.parametrize("path", SELECTIONS, ids=lambda p: p.name)
def test_no_filter_is_longer_than_windows_takes(path: Path) -> None:
    # Windows takes 21 comparisons on event data and 22 ids in one filter.
    for rule in ET.parse(path).getroot().iter():
        if rule.tag in ("Select", "Suppress"):
            compared = re.findall(r"(\w*)[\])]?\s*(?<!@Name)[!<>]?=", rule.text or "")
            ids = compared.count("EventID")
            assert ids <= 22, rule.text
            assert len(compared) - ids <= 21, rule.text
            # From the eighth "and" it can return the whole log, with no error.
            bare = re.sub(r"\"[^\"]*\"|'[^']*'", "", rule.text or "")
            assert len(re.findall(r"\band\b", bare)) <= 7, rule.text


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


def selected_filters() -> list[tuple[str, str]]:
    """Return the (channel, filter) of each Select in every query."""
    found = wef_build.queries()
    return [(s["channel"], s["xpath"]) for rule in found for s in rule["select"]]


# Refused access to shares and to the directory is far more frequent than any other
# audit failure, so only `compliance` turns it on.
UNAUDITED = {("File Share", "failure"), ("Directory Service Access", "failure")}
# On where a site asks for the file audit.
ASKED_FOR = {("File System", "success")}
# Files on a USB drive, which share their event with the file audit.
NOT_ASKED_FOR = {("Removable Storage", "success")}


def test_a_profile_is_asked_for_in_both_spellings() -> None:
    # The Windows suite can make one of them in each folder.
    text = (WEF / "hyperi-wef-developer.xml").read_text(encoding="utf-8")
    folders = (
        r"C:\Windows\System32\WindowsPowerShell\v1.0",
        r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0",
        r"C:\Program Files\PowerShell\7",
    )
    paths = [
        rf"'{x}\{name}'" for x in folders for name in ("profile.ps1", "Profile.ps1")
    ]
    assert [path for path in paths if path not in text] == []


def test_every_security_event_selected_is_audited() -> None:
    # Group policy clears a host's own audit settings before it applies ours, so an
    # event whose subcategory has no row here is never written.
    shared = Path(__file__).parents[1] / "shared/rules/windows-audit.json"
    table = json.loads(shared.read_text(encoding="utf-8"))["subcategories"]
    more = audit_rows(WEF / "hyperi-windows-audit-policy-compliance.csv")
    asked = audit_rows(WEF / "hyperi-windows-audit-policy-files.csv")
    audited, complied, watched = (
        {
            row["Subcategory GUID"][5:9].upper(): row["Inclusion Setting"].lower()
            for row in rows
        }
        for rows in (audit_rows(), [*audit_rows(), *more], asked)
    )
    selected: set[int] = set()
    for channel, xpath in selected_filters():
        if channel == "Security":
            selected |= event_ids(xpath) or set()
    lost = {
        (row["name"], outcome)
        for row in table
        for outcome in ("success", "failure")
        if selected & set(row[outcome]) and outcome not in audited.get(row["id"], "")
    }
    assert lost == UNAUDITED | ASKED_FOR | NOT_ASKED_FOR
    ids = {row["name"]: row["id"] for row in table}
    assert all(outcome in complied[ids[name]] for name, outcome in UNAUDITED)
    assert all(outcome in watched[ids[name]] for name, outcome in ASKED_FOR)
    # The event log service writes 1100 and 1102, whatever is audited.
    written = {1100, 1102}.union(
        *(
            row[key]
            for row in table
            for key in ("success", "failure", "always")
            if key in row
        )
    )
    assert selected <= written


# The providers of labelled events, by log, where no query on that log names them.
UNNAMED = {
    "Application": {"MSSQLSERVER", "MSSQL$*"},
    "DNS Server": {"Microsoft-Windows-DNS-Server-Service"},
    "Security": {"Microsoft-Windows-Security-Auditing"},
}


def test_attack_lookup_rows_are_events_a_query_selects() -> None:
    queries = selected_filters()
    with (WEF / "hyperi-wef-attack.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    for row in rows:
        event, provider = int(row["event_id"]), row["provider"]
        on_channel = [text for path, text in queries if path == row["channel"]]
        named = set().union(*(providers(text) for text in on_channel))
        known = {"", *UNNAMED.get(row["channel"], ())}
        assert provider in known or provider.casefold() in named, row
        # A provider ending in * is one name of many, such as a SQL Server instance's.
        name = "" if provider.endswith("*") else provider
        assert any(selects(text, name, event) for text in on_channel), row
    # The Security log's own service events, which its queries pick by id alone.
    own = {r["event_id"]: r["provider"] for r in rows if r["channel"] == "Security"}
    assert {own["1100"], own["1102"]} == {"Microsoft-Windows-Eventlog"}


@pytest.mark.parametrize(("lower", "higher"), [("low", "medium"), ("medium", "high")])
def test_each_level_holds_the_one_below(lower: str, higher: str) -> None:
    below = query_ids(WEF / f"hyperi-wef-{lower}.xml")
    above = query_ids(WEF / f"hyperi-wef-{higher}.xml")
    assert below < above


def test_the_flow_test_marker_is_in_every_level() -> None:
    low = ET.parse(WEF / "hyperi-wef-low.xml").getroot()
    selects = " ".join((rule.text or "") for query in low for rule in query)
    assert "HyperI-WEF-Test" in selects


@pytest.mark.parametrize("name", ["developer", "dns-server"])
def test_only_the_lists_for_it_take_a_query_for_hosts_without_sysmon(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    bare = wef_build.lists()[name][0]["id"]
    rules = [
        {**rule, "without": "sysmon"} if rule["id"] == bare else rule
        for rule in wef_build.queries()
    ]
    monkeypatch.setattr(wef_build, "queries", lambda: rules)
    with pytest.raises(ValueError, match=f"in {name} would go to hosts with Sysmon"):
        wef_build.lists()
