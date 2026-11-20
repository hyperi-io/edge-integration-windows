"""The WEF event selections and the audit policy in wef/ are well-formed.

Windows loads neither file here. These checks catch what an import would reject
or misread: broken XML, a query with no channel, and an audit policy row whose
setting value contradicts its inclusion setting.
"""

import csv
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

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
