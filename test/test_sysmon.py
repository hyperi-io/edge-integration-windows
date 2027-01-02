"""The committed Sysmon configs match their sources, and the levels stack.

sysmon/selection.csv decides which modules each level merges, and
sysmon/ledger.csv records a decision on every rule the other pinned sources
have that sysmon-modular lacks. These checks fail when a committed config has
drifted, when a pinned source has a module or rule with no row, and when a
heavier level would log less than a lighter one.
"""

import csv
import filecmp
import itertools
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Set
from pathlib import Path

import pytest

import sysmon_build
import sysmon_fire
import sysmon_levels
from sysmon_levels import condition_matches

# Lighter level first: each heavier level logs everything the lighter one does.
STACK = list(itertools.pairwise(sysmon_build.LEVELS))
OVERLAYS = list(sysmon_build.overlays())
KIRO = "rule=AI hooks: Kiro"


def filters(path: Path) -> dict[tuple[str, str], set[str]]:
    """Return each event filter of a config as a set of rule strings.

    The key is the event and its onmatch value. A rule is its XML with the
    whitespace between elements dropped, so a compound rule stays one rule.
    """
    found: dict[tuple[str, str], set[str]] = {}
    for node in ET.parse(path).getroot().iter():
        onmatch = node.get("onmatch")
        if onmatch is None:
            continue
        rules = {
            "".join(ET.tostring(rule, encoding="unicode").split()) for rule in node
        }
        found.setdefault((node.tag, onmatch), set()).update(rules)
    return found


@pytest.fixture(scope="session")
def written(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build every config into a scratch folder."""
    folder = tmp_path_factory.mktemp("sysmon")
    sysmon_build.write_all(folder)
    return folder


@pytest.fixture(scope="session")
def rendered(written: Path) -> dict[str, Path]:
    """Return the new build of every level."""
    places = {level: sysmon_build.reference(level) for level in sysmon_build.LEVELS}
    home = sysmon_build.SYSMON
    return {name: written / path.relative_to(home) for name, path in places.items()}


def configs(folder: Path) -> set[Path]:
    """Return the place of every built file in a folder."""
    return {path.relative_to(folder) for path in folder.rglob("hyperi-*.*")}


def rule_names(config: Path) -> list[str]:
    return [node.get("name", "") for node in ET.parse(config).iter()]


def test_configs_are_current(written: Path) -> None:
    folder = sysmon_build.SYSMON
    assert configs(folder) == configs(written)
    for place in configs(folder):
        assert filecmp.cmp(written / place, folder / place, shallow=False), (
            f"sysmon/{place} is stale: "
            "run `uv run --locked python sysmon_build.py render` in test/"
        )


def test_names_without_labels_never_change(written: Path) -> None:
    # Sites search on these names, and a renamed module file would change one.
    names: set[str] = set()
    for place in (p for p in configs(written) if p.suffix == ".xml"):
        for name in rule_names(written / place):
            found = re.search(r"(?:^|,)(rule=.*)", name)
            assert found or "technique_" not in name, f"{place}: {name} has no rule="
            if found:
                names.add(found[1])
    listed = Path(__file__).with_name("sysmon_rule_names.txt")
    assert sorted(names) == listed.read_text(encoding="utf-8").splitlines(), (
        f"{listed.name} lists other names"
    )


@pytest.mark.parametrize(
    ("name", "found"),
    [
        (
            "technique_id=T1,technique_name=a, b",
            "technique_id=T1,technique_name=a, b,X",
        ),
        (f"technique_id=T1546,technique_name=a,{KIRO}", None),
        (KIRO, None),
    ],
)
def test_full_name(name: str, found: str | None) -> None:
    wanted = found.replace("X", "rule=include_x") if found else name
    assert sysmon_build.full_name(name, "10_process_access/include_x.xml") == wanted


def test_current_name() -> None:
    old = "technique_id=T1021.004,technique_name=Remote Services: SSH"
    new = "technique_id=T1021.004,technique_name=SSH"
    assert sysmon_build.current_name(old) == new
    assert sysmon_build.current_name(f"{old},rule=a") == f"{new},rule=a"
    unknown = "technique_id=T0000,technique_name=a"
    for name in ("AI hooks: Kiro", unknown):
        assert sysmon_build.current_name(name) == name


@pytest.mark.parametrize(
    ("relation", "name", "inside", "found"),
    [
        ("and", "Fltmc", "technique_id=T1685,a=b", ["", "", "technique_id=T1685"]),
        ("and", "Fltmc", "a", ["", "", "Fltmc"]),
        ("and", "technique_id=T1", "technique_id=T2", ["", "", "technique_id=T1"]),
        ("and", "", "", ["", "", ""]),
        # Any one condition is a match here, so each keeps its name.
        ("or", "Fltmc", "technique_id=T1685", ["Fltmc", "technique_id=T1685", ""]),
    ],
)
def test_name_last(relation: str, name: str, inside: str, found: list[str]) -> None:
    root = ET.fromstring(
        f'<Sysmon><Rule groupRelation="{relation}" name="{name}">'
        f'<Image name="{inside}">a</Image><Image>b</Image></Rule></Sysmon>'
    )
    sysmon_build.name_last(root)
    names = [e.get("name", "").split(",")[0] for e in root[0].iter()]
    assert names == found


def test_name_last_takes_the_group_name_and_skips_comments() -> None:
    root = ET.fromstring(
        '<Sysmon><RuleGroup name="shared"><ProcessCreate onmatch="include">'
        '<Rule groupRelation="and"><Image>a</Image><Image>b</Image><!--c--></Rule>'
        '<Image>c</Image><Image name="own">d</Image>'
        "</ProcessCreate></RuleGroup></Sysmon>",
        ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)),
    )
    sysmon_build.name_last(root)
    named = [(e.text, e.get("name")) for e in root.iter() if e.get("name")]
    assert named == [("b", "shared"), ("c", "shared"), ("d", "own")]


def test_every_overlay_is_a_shared_profile() -> None:
    known = json.loads(sysmon_build.profiles())["profiles"]
    assert [name for name in OVERLAYS if known.get(name) != [name]] == []
    assert known["iis"] == ["web"]
    assert known["tls-check"] == []


def test_every_overlay_module_has_a_row_that_says_so() -> None:
    rows = {module.path: module for module in sysmon_build.selection()}
    alone = {
        path
        for paths in sysmon_build.overlays().values()
        for path in paths
        if not rows[path].levels
    }
    for path in alone:
        assert "overlay only" in rows[path].reason, path


def test_browser_lookups_keep_the_tunnel_and_paste_sites() -> None:
    folder = sysmon_build.SYSMON / "modules" / "22_dns_query"
    sites = [
        node.text
        for node in ET.parse(folder / "include_tunnel_and_paste_services.xml").iter(
            "QueryName"
        )
    ]
    kept = ET.parse(folder / "exclude_pinned_browsers.xml").iter("QueryName")
    assert {node.text for node in kept} == {";".join(map(str, sites))}


def test_selection_accounts_for_every_upstream_module() -> None:
    root = sysmon_build.upstream()
    upstream = {str(p.relative_to(root)) for p in root.glob("[0-9]*_*/*.xml")}
    selected = {
        module.path
        for module in sysmon_build.selection()
        if module.source == sysmon_build.UPSTREAM
    }
    assert upstream - selected == set(), "upstream modules with no selection row"
    assert selected - upstream == set(), "selection rows for modules upstream dropped"


def test_selection_rows_are_complete() -> None:
    roots = {
        sysmon_build.UPSTREAM: sysmon_build.upstream(),
        sysmon_build.OURS: sysmon_build.SYSMON / "modules",
    }
    seen = set()
    for module in sysmon_build.selection():
        assert module.source in roots, f"{module.path}: unknown source"
        assert (roots[module.source] / module.path).is_file(), f"{module.path}: no file"
        assert module.reason, f"{module.path}: no reason"
        assert module.path not in seen, f"{module.path}: listed twice"
        seen.add(module.path)
    ours = roots[sysmon_build.OURS]
    files = {str(p.relative_to(ours)) for p in ours.glob("*/*.xml")}
    listed = {
        module.path
        for module in sysmon_build.selection()
        if module.source == sysmon_build.OURS
    }
    assert files == listed, "modules with no selection row"


def test_selection_flags_are_y_or_n() -> None:
    path = sysmon_build.SYSMON / "selection.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            assert None not in row, f"{row['module']}: a comma outside quotes"
            flags = {row[flag] for flag in (*sysmon_build.LEVELS, "reviewed")}
            assert flags <= {"y", "n"}, row["module"]


@pytest.mark.parametrize(("lighter", "heavier"), STACK)
def test_heavier_level_logs_what_the_lighter_does(
    rendered: dict[str, Path], lighter: str, heavier: str
) -> None:
    light, heavy = (sysmon_build.parse(rendered[level]) for level in (lighter, heavier))
    for event in {node.tag for node in light.iter() if node.get("onmatch")}:
        included = sysmon_levels.blocks(heavy, event, "include")
        wanted = list(sysmon_levels.rules(light, event, "include"))
        if not wanted and sysmon_levels.blocks(light, event, "include"):
            continue
        assert included or sysmon_levels.blocks(heavy, event, "exclude"), (
            f"{heavier} has no {event} filter, and {lighter} has one"
        )
        known = list(sysmon_levels.rules(heavy, event, "include"))
        for rule in wanted if included else []:
            assert sysmon_levels.covered(rule, known), (
                f"{heavier} drops {event} {sysmon_levels.tests_of(rule)}"
            )
        left_out = [
            sysmon_levels.tests_of(rule)
            for rule in sysmon_levels.rules(light, event, "exclude")
        ]
        for rule in sysmon_levels.rules(heavy, event, "exclude"):
            assert sysmon_levels.tests_of(rule) in left_out, (
                f"{heavier} excludes {event} events that {lighter} logs"
            )


@pytest.mark.parametrize("source", sorted({d.source for d in sysmon_build.ledger()}))
def test_ledger_accounts_for_every_source_rule(source: str) -> None:
    rows = [d.rule for d in sysmon_build.ledger() if d.source == source]
    assert len(rows) == len(set(rows)), f"{source}: a rule is listed twice"
    wanted = sysmon_build.candidates(source)
    assert wanted - set(rows) == set(), f"{source} rules with no ledger row"
    assert set(rows) - wanted == set(), f"ledger rows for rules {source} no longer has"


def merged_modules() -> dict[str, Path]:
    """Return the file of every module that a level or overlay merges."""
    modules: dict[str, Path] = {}
    for level in sysmon_build.LEVELS:
        modules.update(sysmon_build.level_modules(level))
    for name in OVERLAYS:
        modules.update(sysmon_build.overlay_modules(name))
    return modules


@pytest.mark.parametrize(
    "listed",
    [
        sysmon_build.FIRST,
        set(sysmon_build.CATCH_ALL),
        sysmon_build.corrections().keys(),
        sysmon_build.attack_rows().keys(),
        sysmon_build.narrowed().keys(),
    ],
    ids=["FIRST", "CATCH_ALL", "corrections.yaml", "attack.csv", "narrowed.yaml"],
)
def test_a_list_names_modules_the_build_merges(listed: Set[str]) -> None:
    assert not listed - merged_modules().keys()


def test_every_rule_has_an_attack_decision() -> None:
    rows = sysmon_build.attack_rows()
    for module, path in merged_modules().items():
        taken = sysmon_build.label(module, sysmon_build.read_module(module, path)[0])
        assert None not in taken, f"{module}: a rule with no attack.csv row"
        unused = set(range(len(rows.get(module, [])))) - set(taken)
        assert not unused, f"{module}: attack.csv rows no rule takes: {unused}"


def test_a_correction_whose_text_is_gone_stops_the_build(tmp_path: Path) -> None:
    source = tmp_path / "module.xml"
    source.write_text("<Sysmon/>", encoding="utf-8")
    module = next(iter(sysmon_build.corrections()))
    with pytest.raises(ValueError, match="no longer has"):
        sysmon_build.read_module(module, source)


def test_a_narrowed_rule_that_is_gone_stops_the_build() -> None:
    module, rows = next(iter(sysmon_build.narrowed().items()))
    level = next(iter(rows[0][0]))
    with pytest.raises(ValueError, match="no longer has"):
        sysmon_build.leave_out(module, ET.fromstring("<Sysmon/>"), level)


NAMED = 'name="technique_id=T1003,technique_name=OS Credential Dumping"'


@pytest.mark.parametrize(
    ("group", "rule", "found"),
    [
        ("", "<Image>a</Image>", ["image[is]a"]),
        ("", f"<Image {NAMED}>a</Image>", []),
        (NAMED, "<Image>a</Image>", []),
        ('name="Proxy changes"', "<Image>a</Image>", ["image[is]a"]),
        (
            "",
            f'<Rule groupRelation="or"><Image {NAMED}>a</Image><Image>b</Image></Rule>',
            ["image[is]b"],
        ),
        (
            "",
            f'<Rule groupRelation="and"><Image {NAMED}>a</Image></Rule>',
            [],
        ),
        (
            "",
            '<Rule groupRelation="and"><Image>a</Image><Image>b</Image></Rule>',
            ["image[is]a && image[is]b"],
        ),
        ("", "<!-- a --><Image>a</Image>", ["image[is]a"]),
        (
            "",
            '<Rule groupRelation="or"><!-- a --><Image>a</Image></Rule>',
            ["image[is]a"],
        ),
        (
            "",
            '</ProcessCreate><ProcessCreate onmatch="exclude"><Image>a</Image>',
            [],
        ),
    ],
)
def test_unlabelled_finds_rules_with_no_technique(
    group: str, rule: str, found: list[str]
) -> None:
    root = ET.fromstring(
        f'<Sysmon><RuleGroup {group}><ProcessCreate onmatch="include">{rule}'
        "</ProcessCreate></RuleGroup></Sysmon>",
        ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)),
    )
    rules = sysmon_build.unlabelled(root)
    assert [sysmon_build.condition_text(r) for r in rules] == found


def test_ledger_decisions_are_complete() -> None:
    for row in sysmon_build.ledger():
        where = f"{row.source} {row.rule}"
        assert row.decision in ("keep", "drop"), f"{where}: undecided ({row.decision})"
        assert row.reason, f"{where}: a decision with no reason"


IMAGE_FIELDS = frozenset(
    {"Image", "SourceImage", "ParentImage", "TargetImage", "ImageLoaded"}
)


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_no_exclusion_trusts_a_lolbas_binary(
    rendered: dict[str, Path], level: str
) -> None:
    root = ET.parse(rendered[level]).getroot()
    assert trusted_lolbas(root, sysmon_build.lolbas_paths()) == []


ADMIN_ROOT = re.compile(
    r"c:\\((program files( \(x86\))?|windows)\\\w"
    r"|programdata\\microsoft\\windows defender)",
    re.IGNORECASE,
)
# Folders under it that ordinary users can write to.
USER_WRITABLE = (
    "c:\\windows\\temp\\",
    "c:\\windows\\tasks\\",
    "c:\\windows\\tracing\\",
    "c:\\windows\\system32\\spool\\drivers\\color\\",
    "c:\\windows\\system32\\tasks\\",
    "c:\\windows\\syswow64\\tasks\\",
    "c:\\windows\\registration\\crmlog\\",
    "c:\\windows\\system32\\com\\dmp\\",
    "c:\\windows\\system32\\spool\\printers\\",
    "c:\\windows\\system32\\fxstmp\\",
    "c:\\windows\\system32\\microsoft\\crypto\\rsa\\machinekeys\\",
    "c:\\windows\\ccm\\logs\\",
    "c:\\windows\\ccm\\inventory\\noidmifs\\",
)
MACHINE_KEY = re.compile(r"hklm\\\w", re.IGNORECASE)
# No file on disk can take either name.
KERNEL_IMAGES = frozenset({"System", "<unknown process>"})
# docs/sysmon-design-notes.md says why each can stand alone.
TRUSTED = frozenset(
    {
        ("GrantedAccess", "0x1000"),
        ("GrantedAccess", "0x101000"),
        ("GrantedAccess", "0x101400"),
        ("GrantedAccess", "0x1400"),
    }
)
# Each works with no value in it, so its creation is the one event there is.
VERSION_KEY = r"hklm\software\microsoft\windows\currentversion"
EMPTY_KEYS = (
    r"hklm\system\currentcontrolset\control\minint",
    r"hklm\software\microsoft\amsi\providers\{a}",
    r"hkcr\directory\shellex\contextmenuhandlers\{a}",
    rf"{VERSION_KEY}\authentication\credential providers\{{a}}",
    rf"{VERSION_KEY}\authentication\plap providers\{{a}}",
    rf"{VERSION_KEY}\explorer\browser helper objects\{{a}}",
    r"hklm\software\microsoft\internet explorer\explorer bars\{a}",
)
CSRSS = r"c:\windows\system32\csrss.exe"
SVCHOST = r"c:\windows\system32\svchost.exe"
SVCHOST_32 = r"c:\windows\syswow64\svchost.exe"
SERVICES = r"c:\windows\system32\services.exe"
# Reserved names, certificate authorities and Windows' connectivity check.
OWNED_SUFFIXES = frozenset(
    {
        ".arpa",
        ".arpa.",
        ".localmachine",
        ".msftncsi.com",
        ".digicert.com",
        ".globalsign.com",
        ".globalsign.net",
        ".pki.goog",
        ".amazontrust.com",
        ".usertrust.com",
        "ocsp.identrust.com",
    }
)
OWNED_NAMES = frozenset(
    {
        "amazontrust.com",
        "crl.verisign.com",
        "cscasha2.ocsp-certum.com",
        "localhost",
        "msocsp.com",
        "ocsp.comodoca.com",
        "ocsp.entrust.net",
        "ocsp.godaddy.com",
        "ocsp.int-x3.letsencrypt.org",
        "ocsp.msocsp.com",
        "ocsp.sectigo.com",
        "ocsp.verisign.com",
        "pki-goog.l.google.com",
        "pki.goog",
        "status.rapidssl.com",
        "status.thawte.com",
        "subca.ocsp-certum.com",
    }
)


def loose_exclusions(root: ET.Element) -> list[str]:
    """Return each exclusion that a process can pick its own way into.

    An anchor is something it can't pick: its image in an administrator-only
    folder, a file written there, a full machine registry path, an owned DNS name,
    an entry in TRUSTED, csrss.exe as the parent with its command line, or a
    key being created that isn't in EMPTY_KEYS. A file that is loaded must be
    pinned as well, or any library can take its name. A svchost.exe start
    needs services.exe as its parent, or hollowing one is hidden. A tampering
    event's image is the victim, so only a kernel pseudo-image counts there.
    """

    def pinned(node: ET.Element) -> bool:
        value = (node.text or "").strip()
        condition = node.get("condition", "is")
        top = MACHINE_KEY if node.tag == "TargetObject" else ADMIN_ROOT

        def safe(part: str) -> bool:
            path = part.lower()
            return bool(top.match(part)) and not any(
                path.startswith(folder)
                or (condition not in ("is", "is any") and folder.startswith(path))
                for folder in USER_WRITABLE
            )

        if condition == "is any":
            return all(safe(part) for part in value.split(";"))
        # A drive can only start a path, and a Run value's name can hold any text.
        if condition == "contains all" and node.tag != "TargetObject":
            return any(safe(part) for part in value.split(";"))
        if condition == "is" and value in KERNEL_IMAGES:
            return True
        return condition in ("is", "begin with") and safe(value)

    def anchors(node: ET.Element) -> bool:
        if node.tag in ("Image", "SourceImage", "TargetFilename", "TargetObject"):
            return pinned(node)
        condition = node.get("condition", "is")
        if node.tag == "QueryName":
            owned = {"is": OWNED_NAMES, "end with": OWNED_SUFFIXES}
            return text(node) in owned.get(condition, ())
        return condition == "is" and (node.tag, text(node)) in TRUSTED

    def text(node: ET.Element) -> str:
        return (node.text or "").strip().lower()

    def loose(event: str, group: list[ET.Element]) -> bool:
        def chosen(tag: str, *conditions: str) -> set[str]:
            return {
                text(c)
                for c in group
                if c.tag == tag and c.get("condition", "is") in conditions and text(c)
            }

        if event == "ProcessTampering":
            return not chosen("Image", "is") & {i.lower() for i in KERNEL_IMAGES}
        parents = chosen("ParentImage", "is")
        images = [c for c in group if c.tag == "Image"]
        if (
            event == "ProcessCreate"
            and SERVICES not in parents
            and images
            and any(
                all(
                    condition_matches(c.get("condition", "is"), c.text or "", path)
                    for c in images
                )
                for path in (SVCHOST, SVCHOST_32)
            )
        ):
            return True
        if CSRSS in parents and chosen("ParentCommandLine", "is", "begin with"):
            return False
        loaded = [c for c in group if c.tag == "ImageLoaded"]
        if (loaded or event == "ImageLoad") and not any(pinned(c) for c in loaded):
            return True
        if "createkey" in chosen("EventType", "is"):
            keys = [c for c in group if c.tag == "TargetObject"]
            return any(
                all(
                    condition_matches(c.get("condition", "is"), c.text or "", key)
                    for c in keys
                )
                for key in EMPTY_KEYS
            )
        return not any(anchors(c) for c in group)

    found = []
    for event in root.iter():
        if event.get("onmatch") != "exclude":
            continue
        for rule in event:
            together = rule.tag == "Rule" and rule.get("groupRelation") == "and"
            conditions = list(rule) if rule.tag == "Rule" else [rule]
            for group in [conditions] if together else [[c] for c in conditions]:
                if loose(event.tag, group):
                    found.append(f"{event.tag}: {[c.text for c in group]}")
    return found


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_no_exclusion_is_loose(rendered: dict[str, Path], level: str) -> None:
    assert loose_exclusions(ET.parse(rendered[level]).getroot()) == []


@pytest.mark.parametrize(
    ("exclusion", "loose"),
    [
        ('<Image condition="is">C:\\Program Files\\Vendor\\a.exe</Image>', False),
        ('<Image condition="begin with">C:\\Windows\\Temp\\</Image>', True),
        ('<Image condition="begin with">C:\\Windows\\Temp</Image>', True),
        ('<Image condition="begin with">C:\\Windows\\System32\\</Image>', True),
        ('<Image condition="is">C:\\Windows\\Tasks\\a.exe</Image>', True),
        ('<Image condition="end with">a.exe</Image>', True),
        ('<Image condition="image">a.exe</Image>', True),
        ('<Image condition="contains">unknown process</Image>', True),
        ('<Image condition="is">&lt;unknown process&gt;</Image>', False),
        ('<Image condition="is any">C:\\Windows\\a.exe;C:\\Users\\a.exe</Image>', True),
        ('<TargetImage condition="is">C:\\Windows\\a.exe</TargetImage>', True),
        ('<ParentImage condition="is">C:\\Windows\\a.exe</ParentImage>', True),
        (
            '<Rule groupRelation="and"><Image condition="end with">a.exe</Image>'
            '<CommandLine condition="contains">/a</CommandLine></Rule>',
            True,
        ),
        (
            '<Rule groupRelation="or"><Image condition="is">C:\\Windows\\a.exe</Image>'
            '<ParentImage condition="is">C:\\Windows\\b.exe</ParentImage></Rule>',
            True,
        ),
        (
            '<Rule groupRelation="and"><Image condition="is">C:\\Windows\\a.exe</Image>'
            '<ImageLoaded condition="end with">\\a.dll</ImageLoaded></Rule>',
            True,
        ),
        (
            '<Rule groupRelation="and"><Image condition="is">C:\\Windows\\a.exe</Image>'
            '<ImageLoaded condition="begin with">C:\\Windows\\a\\</ImageLoaded>'
            '<ImageLoaded condition="end with">\\a.dll</ImageLoaded></Rule>',
            False,
        ),
        ('<Image condition="begin with">C:\\Windows\\</Image>', True),
        ('<TargetObject condition="end with">\\a</TargetObject>', True),
        ('<TargetObject condition="is">HKLM\\System\\a</TargetObject>', False),
        ('<TargetObject condition="is any">HKLM\\a;HKU\\a</TargetObject>', True),
        ('<TargetFilename condition="is">C:\\Windows\\a</TargetFilename>', False),
        ('<ParentImage condition="end with">\\csrss.exe</ParentImage>', True),
        (
            '<ParentImage condition="is">C:\\Users\\a\\csrss.exe</ParentImage>',
            True,
        ),
        ('<CommandLine condition="is">a.exe /a</CommandLine>', True),
        ('<PipeName condition="is">\\a</PipeName>', True),
        (
            '<TargetObject condition="contains all">HKLM\\a;\\b</TargetObject>',
            True,
        ),
        (f"<ParentImage>{CSRSS}</ParentImage>", True),
        (
            f'<Rule groupRelation="and"><ParentImage>{CSRSS}</ParentImage>'
            "<ParentCommandLine>a.exe</ParentCommandLine></Rule>",
            False,
        ),
        (
            f'<Rule groupRelation="and"><ParentImage>{CSRSS}</ParentImage>'
            '<ParentCommandLine condition="is not">a.exe</ParentCommandLine></Rule>',
            True,
        ),
        (
            f'<Rule groupRelation="and"><ParentImage>{CSRSS}</ParentImage>'
            '<ParentCommandLine condition="begin with"></ParentCommandLine></Rule>',
            True,
        ),
        ("<Image>C:\\Windows\\System32\\svchost.exe</Image>", True),
        ("<Image>C:\\Windows\\SysWOW64\\svchost.exe</Image>", True),
        (
            '<Image condition="is any">C:\\Windows\\System32\\a.exe;'
            "C:\\Windows\\System32\\svchost.exe</Image>",
            True,
        ),
        (
            f'<Rule groupRelation="and"><Image>{SVCHOST}</Image>'
            f"<ParentImage>{SERVICES}</ParentImage></Rule>",
            False,
        ),
        (
            '<Rule groupRelation="and"><Image condition="end with">\\svchost.exe'
            f"</Image><ParentImage>{SERVICES}</ParentImage></Rule>",
            True,
        ),
        ('<QueryName condition="end with">.digicert.com</QueryName>', False),
        ('<QueryName condition="end with">.example.com</QueryName>', True),
        ('<QueryName condition="end with">.co.uk</QueryName>', True),
        ('<QueryName condition="end with">.arpa</QueryName>', False),
        ('<QueryName condition="end with">.com</QueryName>', True),
        ('<QueryName condition="end with">example.com.</QueryName>', True),
        ('<QueryName condition="end with">example.co.uk</QueryName>', True),
        ('<QueryName condition="end with">example.com</QueryName>', True),
        ('<QueryName condition="contains">example.com</QueryName>', True),
        ('<QueryName condition="is">example.com</QueryName>', True),
        ('<QueryName condition="is">ocsp.digicert.com</QueryName>', True),
        ('<QueryName condition="is">msocsp.com</QueryName>', False),
        ('<QueryName condition="is not">example.com</QueryName>', True),
        ("<IntegrityLevel>AppContainer</IntegrityLevel>", True),
        ("<EventType>CreateKey</EventType>", True),
        (
            '<Rule groupRelation="and"><EventType>CreateKey</EventType>'
            '<TargetObject condition="not end with">\\MiniNt</TargetObject></Rule>',
            True,
        ),
        ("<GrantedAccess>0x1400</GrantedAccess>", False),
        ("<GrantedAccess>0x1fffff</GrantedAccess>", True),
    ],
)
def test_loose_exclusions_finds_one(exclusion: str, loose: bool) -> None:
    root = ET.fromstring(
        f'<Sysmon><ProcessCreate onmatch="exclude">{exclusion}</ProcessCreate></Sysmon>'
    )
    assert bool(loose_exclusions(root)) is loose


@pytest.mark.parametrize(
    ("image", "loose"),
    [(r"C:\Program Files\Vendor\a.exe", True), ("&lt;unknown process&gt;", False)],
)
def test_a_tampered_program_is_no_anchor(image: str, loose: bool) -> None:
    root = ET.fromstring(
        '<Sysmon><ProcessTampering onmatch="exclude">'
        f'<Image condition="is">{image}</Image></ProcessTampering></Sysmon>'
    )
    assert bool(loose_exclusions(root)) is loose


def test_an_image_load_exclusion_names_the_file_loaded() -> None:
    root = ET.fromstring(
        '<Sysmon><ImageLoad onmatch="exclude">'
        "<Image>C:\\Windows\\System32\\a.exe</Image></ImageLoad></Sysmon>"
    )
    assert loose_exclusions(root) != []


CONFIGS = [
    *(sysmon_build.reference(level) for level in sysmon_build.LEVELS),
    *(
        sysmon_build.overlay_reference(name, level)
        for name in OVERLAYS
        for level in sysmon_build.LEVELS
    ),
]


@pytest.mark.parametrize(
    "config",
    CONFIGS,
    ids=lambda config: config.stem,
)
def test_a_half_matched_rule_names_no_event(config: Path) -> None:
    rules = ET.parse(config).getroot().iterfind(".//Rule[@groupRelation='and']")
    early = [e.get("name") for rule in rules for e in (rule, *rule[:-1])]
    assert not any(early)


@pytest.mark.parametrize("config", CONFIGS, ids=lambda config: config.stem)
def test_image_load_rules_read_no_stored_name(config: Path) -> None:
    fields = {
        node.tag
        for event in ET.parse(config).getroot().iter("ImageLoad")
        for node in event.iter()
    }
    # SignatureStatus has Sysmon check each file, at a cost Measure-Sysmon.ps1 shows.
    assert fields <= {"ImageLoad", "Rule", "Image", "ImageLoaded", "SignatureStatus"}


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            '<OriginalFileName condition="is">clr.dll</OriginalFileName>',
            '<ImageLoaded condition="end with">\\clr.dll</ImageLoaded>',
        ),
        (
            '<OriginalFileName name="T1" condition="is"> a.dll </OriginalFileName>',
            '<ImageLoaded name="T1" condition="end with">\\a.dll</ImageLoaded>',
        ),
        (
            '<OriginalFileName condition="is" name="T1">a.dll</OriginalFileName>',
            '<ImageLoaded condition="end with" name="T1">\\a.dll</ImageLoaded>',
        ),
        ('<Image condition="is">a.exe</Image>', '<Image condition="is">a.exe</Image>'),
    ],
)
def test_name_by_path(before: str, after: str) -> None:
    assert sysmon_build.name_by_path(before) == after


@pytest.mark.parametrize(
    ("module", "message"),
    [
        (
            '<OriginalFileName condition="is any">a.dll;b.dll</OriginalFileName>',
            "no path form",
        ),
        (
            '<OriginalFileName condition="is">a.dll;b.dll</OriginalFileName>',
            "no path form",
        ),
        (
            '<OriginalFileName condition="contains">a.dll</OriginalFileName>',
            "no path form",
        ),
        (
            '<OriginalFileName condition="is">b\\a.dll</OriginalFileName>',
            "no path form",
        ),
        ("<OriginalFileName>a.dll</OriginalFileName>", "no path form"),
        (
            '<ImageLoad onmatch="exclude">'
            '<OriginalFileName condition="is">a.dll</OriginalFileName></ImageLoad>',
            "pinned copy",
        ),
        (
            "<ImageLoad onmatch = 'exclude'>"
            '<OriginalFileName condition="is">a.dll</OriginalFileName></ImageLoad>',
            "pinned copy",
        ),
    ],
)
def test_name_by_path_rejects_a_test_it_cannot_change(
    module: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        sysmon_build.name_by_path(module)


def event_tag(config: Path, name: str, fields: Mapping[str, str]) -> str | None:
    """Return the name of the rule that logs an event, or None if it is not logged.

    In an or rule, the condition that matched gives the name, as Sysmon does. A
    rule with no name returns an empty string, and so does an event that a
    config with no include filter for it logs. A field that is not in fields
    is empty.

    Raises:
        ValueError: If the config has no filter for the event, or Sysmon spells a
            field another way.
    """
    for field, text in sysmon_fire.as_written(fields).items():
        if text.lower() != fields[field].lower():
            raise ValueError(f"Sysmon writes {fields[field]} as {text}")

    def hits(rule: ET.Element) -> list[ET.Element]:
        """Return what matched, in the order that gives the event its name."""
        group = list(rule) if rule.tag == "Rule" else [rule]
        matched = [
            c
            for c in group
            if condition_matches(
                c.get("condition", "is"), c.text or "", fields.get(c.tag, "")
            )
        ]
        if rule.get("groupRelation") == "and":
            return [rule, *matched] if len(matched) == len(group) else []
        return [matched[0], rule] if matched else []

    rules: dict[str | None, list[ET.Element]] = {}
    for event in ET.parse(config).getroot().iter(name):
        rules.setdefault(event.get("onmatch"), []).extend(event)
    if not rules:
        raise ValueError(f"{config.name} has no {name} filter")
    if any(hits(rule) for rule in rules.get("exclude", [])):
        return None
    if "include" not in rules:
        return ""
    for rule in rules["include"]:
        if matched := hits(rule):
            return next((n for e in matched if (n := e.get("name"))), "")
    return None


# An event that must be logged, whatever its tag.
LOGGED = "logged"


def assert_tag(tag: str | None, technique: str | None) -> None:
    """Check an event_tag result: None is not logged, "" is no technique, LOGGED any."""
    if technique is None or tag is None:
        assert tag == technique
    elif technique != LOGGED:
        found = re.search(r"technique_id=([^,]+)", tag)
        assert (found.group(1) if found else "") == technique


type ByLevel = Mapping[str, str | None]


def levels(low: str | None, medium: str | None, high: str | None) -> ByLevel:
    """Return the technique of an event that the levels treat differently."""
    return {"low": low, "medium": medium, "high": high}


def high_alone(technique: str) -> ByLevel:
    return levels(None, None, technique)


def not_low(technique: str) -> ByLevel:
    return levels(None, technique, technique)


def at_level(technique: str | ByLevel | None, level: str) -> str | None:
    return technique[level] if isinstance(technique, Mapping) else technique


POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
POWERSHELL_32 = r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
MSHTA = r"C:\Windows\System32\mshta.exe"
DOTNET = r"C:\Windows\Microsoft.NET"
RUNTIME = [
    rf"C:\Windows\{folder}\mscoree.dll" for folder in ("System32", "SysWOW64")
] + [
    rf"{DOTNET}\{folder}\v4.0.30319\{name}.dll"
    for folder in ("Framework", "Framework64", "FrameworkArm64")
    for name in ("mscoreei", "mscoreeis", "clr", "clrjit", "mscorlib")
]
NATIVE_IMAGES = r"C:\Windows\assembly\NativeImages_v4.0.30319"
AUTOMATION = rf"{NATIVE_IMAGES}_64\a\0a\System.Management.Automation"
RUNTIMES = [rf"{DOTNET}\a\{name}.dll" for name in ("clr", "mscorwks")]
ODD_HOSTS = [
    rf"C:\Windows\System32\{name}.exe"
    for name in (
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "rundll32",
        "wmic",
        "notepad",
        "svchost",
        "spoolsv",
        "cmstp",
    )
]
REMOTING = r"C:\Windows\system32\wsmprovhost.exe"
REMOTING_32 = r"C:\Windows\SysWOW64\wsmprovhost.exe"
STORE_PWSH = r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.5_x64__a\pwsh.exe"
ODD_FOLDERS = [
    r"C:\Users\a\AppData\Local\a",
    r"C:\Windows\Temp",
    r"C:\Users\Public",
    r"C:\ProgramData",
    r"C:\Users\a\Downloads",
    r"C:\Users\a\Documents",
    r"C:\Users\a\Desktop",
    r"C:\Users\a\Music",
    r"C:\Users\a\Videos",
    r"C:\PerfLogs",
    r"C:\Windows\Tasks",
    r"C:\Windows\Tracing",
    r"C:\Windows\Fonts",
    r"C:\Windows\Debug",
    r"C:\Windows\Media",
    r"C:\Windows\Help",
    r"C:\Windows\addins",
    r"C:\inetpub\wwwroot",
    r"C:\a\htdocs",
    r"C:\$Recycle.bin\a",
]


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
@pytest.mark.parametrize(
    ("image", "loaded", "technique"),
    [
        *((POWERSHELL, path, None) for path in RUNTIME),
        *((POWERSHELL_32, path, None) for path in RUNTIME),
        *((r"C:\Tools\powershell.exe", path, high_alone("T1055")) for path in RUNTIME),
        *((host, path, "T1055") for host in ODD_HOSTS for path in RUNTIMES),
        (POWERSHELL, rf"{NATIVE_IMAGES}_64\mscorlib\0a\mscorlib.ni.dll", None),
        (POWERSHELL_32, rf"{NATIVE_IMAGES}_32\mscorlib\0a\mscorlib.ni.dll", None),
        (POWERSHELL, rf"{NATIVE_IMAGES}_ARM64\mscorlib\0a\mscorlib.ni.dll", None),
        (
            r"C:\Tools\a.exe",
            rf"{NATIVE_IMAGES}_64\mscorlib\0a\mscorlib.ni.dll",
            high_alone("T1055"),
        ),
        (POWERSHELL, rf"{AUTOMATION}.ni.dll", high_alone("T1059.001")),
        (REMOTING, rf"{AUTOMATION}.ni.dll", high_alone("T1059.001")),
        (REMOTING_32, rf"{AUTOMATION}.ni.dll", high_alone("T1059.001")),
        (STORE_PWSH, rf"{AUTOMATION}.dll", high_alone("T1059.001")),
        (r"C:\Tools\a.exe", rf"{AUTOMATION}.ni.dll", "T1059.001"),
        (r"C:\Tools\a.exe", rf"{AUTOMATION}.dll", "T1059.001"),
        (POWERSHELL, r"C:\Tools\mscorlib.ni.dll", high_alone("T1055")),
        (POWERSHELL, r"C:\Tools\clr.dll", high_alone("T1055")),
        (MSHTA, r"C:\Windows\System32\jscript9.dll", "T1218.005"),
        (MSHTA, r"C:\Windows\System32\jscript9legacy.dll", "T1218.005"),
        (r"C:\Tools\a.exe", r"C:\Windows\System32\jscript9.dll", None),
        (r"C:\Tools\a.exe", r"C:\Windows\System32\jscript9legacy.dll", None),
        (
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\comsvcs.dll",
            "T1003.004",
        ),
        (r"C:\Tools\a.exe", r"C:\Windows\System32\comsvcs.dll", None),
        (
            r"C:\Tools\powershell.exe",
            r"C:\Windows\System32\amsi.dll",
            high_alone("T1059.001"),
        ),
        (POWERSHELL, r"C:\Windows\System32\amsi.dll", None),
        (r"C:\Tools\a.exe", r"C:\Windows\System32\kernel32.dll", None),
    ],
)
def test_image_load_is_logged_or_not(
    level: str, image: str, loaded: str, technique: str | ByLevel | None
) -> None:
    fields = {"Image": image, "ImageLoaded": loaded, "SignatureStatus": "Valid"}
    tag = event_tag(sysmon_build.reference(level), "ImageLoad", fields)
    assert_tag(tag, at_level(technique, level))


@pytest.mark.parametrize("level", ["low", "medium"])
@pytest.mark.parametrize(
    ("loaded", "status", "technique"),
    [
        *((rf"{folder}\a.dll", "Unavailable", "T1574.001") for folder in ODD_FOLDERS),
        (r"C:\Users\a\AppData\Local\a\a.dll", "Valid", None),
        (r"C:\Users\a\AppData\Local\a\a.pyd", "Unavailable", "T1574.001"),
        (
            r"C:\Users\a\AppData\Local\a\site-packages\a.pyd",
            "Unavailable",
            None,
        ),
        (r"\\a.example.com\DavWWWRoot\a.dll", "Expired", "T1574.001"),
        (r"\\a.example.com\DavWWWRoot\a.dll", "Valid", None),
        (r"C:\Program Files\a\a.dll", "Unavailable", None),
    ],
)
def test_a_library_with_no_good_signature_logs_from_an_odd_place(
    level: str, loaded: str, status: str, technique: str | None
) -> None:
    fields = {"Image": r"C:\a\a.exe", "ImageLoaded": loaded, "SignatureStatus": status}
    tag = event_tag(sysmon_build.reference(level), "ImageLoad", fields)
    assert_tag(tag, technique)


CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CHROME_32 = CHROME.replace("Program Files", "Program Files (x86)")
FIREFOX = r"C:\Program Files\Mozilla Firefox\firefox.exe"
CONTROL = r"HKLM\System\CurrentControlSet"
RUN = r"HKU\S-1-5-21-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
TOOLBAR = r"HKU\S-1-5-21-1\SOFTWARE\Microsoft\Internet Explorer\Toolbar\Locked"
AUTOLOGGER = rf"{CONTROL}\Control\WMI\Autologger\DefenderApiLogger\Start"
MSCORSVW = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsvw.exe"
NGEN = r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngen.exe"
MACHINE = r"HKLM\SOFTWARE\Microsoft"
CREDENTIALS = rf"{MACHINE}\Windows\CurrentVersion\Authentication\Credential Providers"
HELPERS = rf"{MACHINE}\Windows\CurrentVersion\Explorer\Browser Helper Objects"
PRE_LOGON = rf"{MACHINE}\Windows\CurrentVersion\Authentication\Plap Providers"
PERSON = r"HKU\S-1-5-21-1_Classes"
OPEN = r"HKU\S-1-5-21-1_Classes\ms-settings\shell\open\command\(Default)"
MENUS = r"HKU\S-1-5-21-1_Classes\*\shellex\ContextMenuHandlers"
SHELL = r"HKCR\Directory\shellex"
DISABLED = "DWORD (0x00000004)"
MANUAL = "DWORD (0x00000003)"
AUTOMATIC = "DWORD (0x00000002)"
TIME_PROVIDER = rf"{CONTROL}\Services\W32Time\TimeProviders\a\DllName"
TASKMGR = r"C:\Windows\System32\Taskmgr.exe"
LSASS = r"C:\Windows\System32\lsass.exe"
MININT = rf"{CONTROL}\Control\MiniNt"
WINSXS = r"C:\Windows\WinSxS\amd64_microsoft-windows-"
SERVICING = rf"{WINSXS}servicingstack_31bf_10.0_none_1\TiWorker.exe"
SERVICING_ARM = SERVICING.replace("amd64", "arm64")
SXS_SHELL = rf"{WINSXS}powershell-exe_31bf_10.0_none_1\powershell.exe"
STARTUP = r"C:\Users\a\Start Menu\Programs\Startup\a.bat"
OFFICE = r"C:\Program Files\Microsoft Office\root\Office16"
WORD = rf"{OFFICE}\WINWORD.EXE"
OUTLOOK = rf"{OFFICE}\OUTLOOK.EXE"
OUTLOOK_DATA = r"C:\Users\a\AppData\Roaming\Microsoft\Outlook"
CODE = r"C:\Program Files\Microsoft VS Code\Code.exe"
READER = r"C:\Program Files (x86)\Adobe\Acrobat Reader DC\Reader\AcroRd32.exe"
ACROBAT = r"C:\Program Files (x86)\Adobe\Acrobat DC\Acrobat\Acrobat.exe"
MPCMDRUN = r"C:\Program Files\Windows Defender\MpCmdRun.exe"
POLICY_TEST = r"C:\Users\a\AppData\Local\Temp\__PSScriptPolicyTest_a.ps1"
POLICY = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{a}"


EVENT_AUTOLOGGER = rf"{CONTROL}\Control\WMI\Autologger\EventLog-System\Start"
CONSENT = r"Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
WEBCAM = rf"HKU\S-1-5-21-1\SOFTWARE\Microsoft\{CONSENT}\webcam\a"
FAKE_CHROME = r"C:\Users\a\Google\Chrome\Application\chrome.exe"
COMSVCS = r"C:\Windows\System32\comsvcs.dll, MiniDump 600 C:\a.dmp full"
COMSVCS_BY_NUMBER = r"C:\Windows\System32\comsvcs.dll #24 600 C:\a.dmp full"
EXPLORER = r"C:\Windows\explorer.exe"
OPERATOR = 'localgroup "Remote Desktop Users" a /add'
FIREWALL_OFF = "advfirewall set allprofiles state off"
FIREWALL_POLICY = rf"{CONTROL}\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_APPS = rf"{FIREWALL_POLICY}\StandardProfile\AuthorizedApplications\List\a"
SYSTEM32 = r"C:\Windows\System32"
CODE_POLICY = rf"{SYSTEM32}\CodeIntegrity\CIPolicies\Active\a.cip"
LSA = rf"{CONTROL}\Control\Lsa"
DESKTOP = rf"{CONTROL}\Control\Terminal Server"
CENTER = r"HKLM\SOFTWARE\Microsoft\Security Center"
OFF = "DWORD (0x00000000)"
ON = "DWORD (0x00000001)"
SETTINGS = "SystemSettingsAdminFlows.exe"
VIRTUALIZATION = "EnableVirtualizationBasedSecurity"
INTEGRITY = "HypervisorEnforcedCodeIntegrity"
MACHINE_POLICY = r"HKLM\SOFTWARE\Policies\Microsoft"
GUARD = rf"{MACHINE_POLICY}\Windows\DeviceGuard"
USER_POLICY = r"HKU\S-1-5-21-1\Software\Policies\Microsoft"
RESTORE = rf"{MACHINE}\Windows NT\CurrentVersion\SystemRestore"
SHELL_FOLDERS = rf"{MACHINE}\Windows\CurrentVersion\Explorer\User Shell Folders"
VARIABLES = r"HKU\S-1-5-21-1\Environment"
RUN_BOX = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
PRINTERS = rf"{CONTROL}\Control\Print\Environments\Windows x64"
HIDDEN_USER = (
    rf"{MACHINE}\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\Userlist\a"
)
NO_DEFINITIONS = {
    "Image": MPCMDRUN,
    "OriginalFileName": "MpCmdRun.exe",
    "CommandLine": f"{MPCMDRUN} -RemoveDefinitions -All",
}
TEAMS = r"C:\Users\a\AppData\Local\Microsoft\Teams\current\Teams.exe"
DEFENDER_DATA = r"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection"
SENSOR = rf"{DEFENDER_DATA}\Cache\a.dat"
FAKE_SENSOR = r"C:\a\Windows Defender\a.exe"


def command(name: str, arguments: str, parent: str = "") -> dict[str, str]:
    image = rf"C:\Windows\System32\{name}"
    return {
        "Image": image,
        "OriginalFileName": name,
        "CommandLine": f"{image} {arguments}",
        "ParentImage": parent or r"C:\Program Files\a\a.exe",
    }


def stored(name: str, arguments: str = "") -> dict[str, str]:
    """Return a process start whose file name differs from the one stored in it."""
    return {"OriginalFileName": name, "Image": r"C:\a\a.exe", "CommandLine": arguments}


def registry(target: str, details: str = "", kind: str = "SetValue") -> dict[str, str]:
    return {"TargetObject": target, "Details": details, "EventType": kind}


def svchost(parent: str) -> dict[str, str]:
    image = r"C:\Windows\system32\svchost.exe"
    command = f"{image} -k netsvcs"
    return {"Image": image, "CommandLine": command, "ParentImage": parent}


def chrome_helper(parent: str) -> dict[str, str]:
    command = f'"{CHROME}" --type=renderer'
    return {"Image": CHROME, "CommandLine": command, "ParentImage": parent}


def new_key(target: str) -> dict[str, str]:
    return {"TargetObject": target, "EventType": "CreateKey"}


TLS_CHECK = r"C:\Program Files\HyperI\TlsCheck\Invoke-HyperiTlsCheck.ps1"
PACKAGES = r"C:\src\venv\Lib\site-packages"
SSH_KEYS = r"C:\ProgramData\ssh\administrators_authorized_keys"
BUILD = r"C:\src\a.exe"
# Where a normal call trace starts.
NTDLL = r"C:\Windows\SYSTEM32\ntdll.dll+9d4c4"
DROPPED = r"C:\Users\Public\a.exe"
SAVED = r"C:\Users\a\Downloads\a"
ACCOUNTS = r"HKLM\SAM\SAM\Domains\Account\Users\000001F4\V"
SERVICE = r"HKLM\SYSTEM\CurrentControlSet\Services\a"
WINDOWS_APP = r"C:\Windows\SystemApps\Microsoft.Windows.Search_1\SearchHost.exe"
CHOCOLATEY = r"C:\ProgramData\chocolatey\bin\a.exe"
UNKNOWN = rf"{NTDLL}|UNKNOWN(0000020B3F4C0000)"
ENDINGS = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def policy_test(user: str, folder: str = "Temp", ending: str = "ps1") -> dict[str, str]:
    target = rf"C:\Windows\{folder}\__PSScriptPolicyTest_a.{ending}"
    return {"Image": POWERSHELL, "TargetFilename": target, "User": user}


def sandboxed(image: str) -> dict[str, str]:
    name = image.rsplit("\\", 1)[-1]
    return {"Image": image, "OriginalFileName": name, "IntegrityLevel": "AppContainer"}


def start_type(service: str, details: str) -> dict[str, str]:
    target = rf"{CONTROL}\Services\{service}\Start"
    return {"TargetObject": target, "Details": details}


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
@pytest.mark.parametrize(
    ("event", "fields", "technique"),
    [
        ("RegistryEvent", start_type("UsoSvc", DISABLED), "T1685"),
        ("RegistryEvent", start_type("UsoSvc", MANUAL), None),
        ("RegistryEvent", start_type("BITS", DISABLED), "T1543.003"),
        ("RegistryEvent", start_type("BITS", MANUAL), None),
        ("RegistryEvent", start_type("BITS", AUTOMATIC), None),
        ("RegistryEvent", start_type("TrustedInstaller", DISABLED), "T1543.003"),
        (
            "RegistryEvent",
            start_type("DeviceAssociationService", DISABLED),
            "T1543.003",
        ),
        ("RegistryEvent", start_type("SysmonDrv", DISABLED), "T1685"),
        ("RegistryEvent", {"TargetObject": rf"{POLICY}\PreviousPolicyAreas"}, None),
        ("RegistryEvent", {"TargetObject": rf"{POLICY}\DllName"}, "T1484.001"),
        ("RegistryEvent", start_type("EventLog", DISABLED), "T1685.001"),
        (
            "ProcessAccess",
            {"SourceImage": TASKMGR, "TargetImage": LSASS, "GrantedAccess": "0x1FFFFF"},
            "T1003.001",
        ),
        (
            "ProcessAccess",
            {"SourceImage": TASKMGR, "TargetImage": LSASS, "GrantedAccess": "0x1400"},
            None,
        ),
        ("RegistryEvent", {"TargetObject": AUTOLOGGER}, "T1685"),
        ("RegistryEvent", {"TargetObject": TIME_PROVIDER}, "T1547.003"),
        ("RegistryEvent", new_key(MININT), "T1685.001"),
        ("RegistryEvent", new_key(rf"{MACHINE}\AMSI\Providers\{{a}}"), "T1685"),
        ("RegistryEvent", new_key(rf"{CREDENTIALS}\{{a}}"), "T1556"),
        ("RegistryEvent", new_key(rf"{PRE_LOGON}\{{a}}"), LOGGED),
        ("RegistryEvent", new_key(rf"{MENUS}\{{a}}"), LOGGED),
        ("RegistryEvent", new_key(rf"{SHELL}\DragDropHandlers\{{a}}"), LOGGED),
        ("RegistryEvent", new_key(rf"{SHELL}\CopyHookHandlers\{{a}}"), LOGGED),
        ("RegistryEvent", new_key(rf"{HELPERS}\{{a}}"), "T1176.001"),
        ("RegistryEvent", new_key(TIME_PROVIDER), None),
        (
            "RegistryEvent",
            {"TargetObject": rf"{MACHINE}\Windows\CurrentVersion\Run\a"},
            "T1547.001",
        ),
        ("RegistryEvent", {"TargetObject": OPEN}, "T1548.002"),
        ("RegistryEvent", registry(r"HKCR\CLSID\{a}\TreatAs\(Default)"), "T1546.015"),
        (
            "RegistryEvent",
            registry(rf"{PERSON}\CLSID\{{a}}\InprocServer32\a"),
            "T1546.015",
        ),
        (
            "RegistryEvent",
            registry(rf"{PERSON}\CLSID\{{a}}\LocalServer32\a"),
            "T1546.015",
        ),
        (
            "RegistryEvent",
            registry(r"HKCR\Drive\shell\a\command\(Default)"),
            "T1546.015",
        ),
        *(
            (
                "RegistryEvent",
                registry(rf"HKU\.DEFAULT\Software\Classes\{place}\a"),
                technique,
            )
            for place, technique in (
                ("Drive", "T1546.015"),
                ("Directory", "T1546.015"),
                ("Folder", "T1546.015"),
                ("AllFilesystemObjects", "T1546.015"),
                (r"protocols\filter", "T1546.015"),
                (r"protocols\handler", "T1546.015"),
                (".exe", "T1546.001"),
                (".cmd", "T1546.001"),
            )
        ),
        ("RegistryEvent", registry(rf"{CENTER}\AntiVirusOverride"), "T1685"),
        ("RegistryEvent", registry(rf"{CENTER}\AntiSpywareOverride"), "T1685"),
        ("RegistryEvent", registry(rf"{CENTER}\AllAlertsDisabled"), "T1685"),
        ("RegistryEvent", registry(rf"{CENTER}\Svc\a"), levels(None, None, "T1685")),
        ("RegistryEvent", registry(r"HKCR\PROTOCOLS\Handler\a\CLSID"), "T1546.015"),
        ("RegistryEvent", registry(r"HKCR\.exe\(Default)"), "T1546.001"),
        ("RegistryEvent", registry(rf"{LSA}\Notification Packages"), "T1556.002"),
        ("RegistryEvent", registry(rf"{LSA}\Security Packages"), "T1547.005"),
        ("RegistryEvent", registry(rf"{LSA}\OSConfig\Security Packages"), "T1547.005"),
        (
            "RegistryEvent",
            registry(rf"{CONTROL}\Control\SecurityProviders\SecurityProviders"),
            "T1547.005",
        ),
        ("RegistryEvent", registry(rf"{DESKTOP}\fDenyTSConnections", OFF), "T1021.001"),
        ("RegistryEvent", registry(rf"{DESKTOP}\fDenyTSConnections", ON), LOGGED),
        (
            "RegistryEvent",
            registry(rf"{PERSON}\a\shell\open\command\DelegateExecute"),
            "T1548.002",
        ),
        (
            "RegistryEvent",
            registry(rf"{PERSON}\AppXa\shell\open\command\DelegateExecute"),
            "T1546.001",
        ),
        (
            "RegistryEvent",
            registry(r"HKLM\SOFTWARE\Microsoft\Command Processor\AutoRun"),
            "T1546",
        ),
        (
            "FileCreate",
            {"TargetFilename": r"C:\Windows\System32\drivers\etc\hosts"},
            "T1565.001",
        ),
        ("FileCreate", {"TargetFilename": TLS_CHECK}, "T1685"),
        ("FileDeleteDetected", {"TargetFilename": TLS_CHECK}, not_low("T1685")),
        (
            "RegistryEvent",
            {
                "TargetObject": r"HKLM\SOFTWARE\HyperI\TlsCheck\State",
                "Image": r"C:\Windows\regedit.exe",
            },
            "T1685",
        ),
        ("FileCreate", {"Image": SERVICING, "TargetFilename": STARTUP}, None),
        ("FileCreate", {"Image": SERVICING_ARM, "TargetFilename": STARTUP}, None),
        (
            "FileCreate",
            {
                "Image": r"C:\Windows\CCM\CcmExec.exe",
                "TargetFilename": r"C:\Windows\CCM\Logs\a.bat",
            },
            None,
        ),
        (
            "FileCreate",
            {
                "Image": r"C:\Tools\a.exe",
                "TargetFilename": r"C:\Windows\CCM\Logs\a.bat",
            },
            "T1059.003",
        ),
        ("RegistryEvent", start_type("WdFilter", DISABLED), "T1685"),
        ("RegistryEvent", start_type("mpssvc", DISABLED), "T1686.003"),
        ("RegistryEvent", start_type("VSS", DISABLED), "T1490"),
        ("RegistryEvent", {"TargetObject": EVENT_AUTOLOGGER}, "T1685.001"),
        ("RegistryEvent", {"TargetObject": WEBCAM, "Image": FAKE_CHROME}, "T1125"),
        ("RegistryEvent", {"TargetObject": WEBCAM, "Image": CHROME}, None),
        ("FileCreate", {"TargetFilename": r"C:\a\Startup\a.lnk"}, "T1547.001"),
        ("FileCreate", {"TargetFilename": r"C:\a\a.csproj"}, "T1127"),
        ("ProcessCreate", command("reg.exe", r"save HKLM\SAM C:\a"), "T1003.002"),
        ("ProcessCreate", command("reg.exe", r"query HKLM\SAM"), "T1012"),
        ("ProcessCreate", command("reg.exe", r"save HKLM\SECURITY C:\a"), "T1003.004"),
        ("ProcessCreate", command("reg.exe", r"save HKLM\SYSTEM C:\a"), "T1003"),
        ("ProcessCreate", command("reg.exe", r'save "HKLM\SYSTEM" C:\a'), "T1003"),
        ("ProcessCreate", command("reg.exe", r"export HKLM\SYSTEM\a C:\a"), "T1012"),
        (
            "ProcessCreate",
            command("reg.exe", r"query HKLM\SYSTEM\AutoSave /s"),
            "T1012",
        ),
        ("ProcessCreate", command("rundll32.exe", COMSVCS_BY_NUMBER), "T1003.001"),
        ("ProcessCreate", command("reg.exe", "save HKLM\\SYSTEM\tC:\\a"), "T1003"),
        (
            "ProcessCreate",
            command("rundll32.exe", "comsvcs.dll,#-65512 6 a"),
            "T1003.001",
        ),
        ("ProcessCreate", command("net.exe", "user /domain"), "T1087.002"),
        ("ProcessCreate", command("net.exe", r"user a /homedir:\a/add"), "T1087.001"),
        ("ProcessCreate", command("net.exe", "user a /delete"), "T1531"),
        ("ProcessCreate", command("net.exe", "user a /active:no"), "T1531"),
        ("ProcessCreate", command("net.exe", "user a /active:yes"), "T1098"),
        ("ProcessCreate", command("net.exe", "user a b /ad"), "T1136.001"),
        ("ProcessCreate", command("net.exe", OPERATOR), "T1098.007"),
        ("ProcessCreate", command("net.exe", "localgroup a user /add"), "T1098.007"),
        ("ProcessCreate", command("net.exe", "localgroup user"), "T1018"),
        ("ProcessCreate", command("fltMC.exe", "unload a"), "T1685"),
        ("ProcessCreate", command("netsh.exe", FIREWALL_OFF), "T1686.003"),
        ("ProcessCreate", NO_DEFINITIONS, "T1685"),
        ("RegistryEvent", start_type("BFE", DISABLED), "T1686.003"),
        ("RegistryEvent", {"TargetObject": rf"{LSA}\RunAsPPL"}, "T1685"),
        ("RegistryEvent", {"TargetObject": rf"{LSA}\NtlmMinClientSec"}, "T1685"),
        ("RegistryEvent", {"TargetObject": rf"{LSA}\Authentication"}, "T1547.002"),
        ("FileCreate", {"TargetFilename": rf"{SYSTEM32}\mimilsa.log"}, "T1003.001"),
        ("FileCreate", {"TargetFilename": rf"{SYSTEM32}\kiwissp.log"}, "T1547.005"),
        ("FileCreate", {"TargetFilename": CODE_POLICY}, "T1685"),
        (
            "FileCreate",
            {"TargetFilename": rf"{SYSTEM32}\a.txt"},
            high_alone("T1574.010"),
        ),
        (
            "FileCreate",
            {"TargetFilename": rf"{SYSTEM32}\a.exe"},
            "T1036.005",
        ),
        ("FileCreate", {"TargetFilename": r"C:\Users\a\Downloads\a.js"}, "T1059.007"),
        ("FileCreate", {"TargetFilename": r"C:\Users\a\Downloads\a.py"}, "T1059.006"),
        ("FileCreate", {"TargetFilename": r"C:\src\a.js"}, high_alone(LOGGED)),
        ("FileCreate", {"TargetFilename": r"C:\src\a.py"}, high_alone(LOGGED)),
        ("FileCreate", {"TargetFilename": rf"{PACKAGES}\a.pth"}, "T1546.018"),
        (
            "FileCreate",
            {"TargetFilename": rf"{PACKAGES}\sitecustomize.py"},
            "T1546.018",
        ),
        ("FileCreate", {"TargetFilename": SSH_KEYS}, "T1098.004"),
        ("FileCreate", {"TargetFilename": r"C:\Windows\System32\a.dll"}, "T1036.005"),
        ("FileCreate", {"TargetFilename": r"C:\Windows\SysWOW64\a\b.exe"}, "T1036.005"),
        ("FileCreate", {"TargetFilename": r"C:\Windows\SysWOW64\a.dll"}, "T1036.005"),
        ("FileCreate", {"TargetFilename": rf"{SYSTEM32}\a.sys"}, "T1547.006"),
        (
            "FileCreate",
            {"TargetFilename": r"C:\Windows\WinSxS\a\b.dll"},
            high_alone(LOGGED),
        ),
        *(
            ("FileCreateTime", {"TargetFilename": rf"C:\Windows\{name}"}, "T1070.006")
            for name in (
                r"System32\a.dll",
                r"System32\a.sys",
                r"SysWOW64\a.dll",
                r"SysWOW64\a.sys",
            )
        ),
        ("FileCreateTime", {"TargetFilename": rf"{SYSTEM32}\a.txt"}, None),
        ("FileCreateTime", {"TargetFilename": r"C:\Windows\a.dll"}, None),
        ("FileCreate", {"TargetFilename": r"C:\Python314\a.pth"}, "T1546.018"),
        ("FileCreate", {"TargetFilename": r"C:\src\a.pth"}, None),
        ("FileDeleteDetected", {"TargetFilename": r"C:\src\a.js"}, high_alone(LOGGED)),
        (
            "FileDeleteDetected",
            {"TargetFilename": rf"{SAVED}.js"},
            not_low("T1070.004"),
        ),
        ("RegistryEvent", registry(rf"{ENDINGS}\.a\UserChoice\ProgId"), "T1546.001"),
        ("RegistryEvent", registry(rf"{ENDINGS}\.a\a"), high_alone(LOGGED)),
        *(
            ("DnsQuery", {"Image": browser, "QueryName": name}, tag)
            for browser in (CHROME, FIREFOX, EDGE)
            for name, tag in (
                ("a.example.com", high_alone(LOGGED)),
                ("pastebin.com", LOGGED),
            )
        ),
        ("DnsQuery", {"Image": r"C:\a\java.exe", "QueryName": "a.example.com"}, LOGGED),
        (
            "ProcessCreate",
            {"Image": r"C:\Tools\rclone-backups\report.exe"},
            not_low(""),
        ),
        ("FileExecutableDetected", {"TargetFilename": r"C:\a\a.sys"}, not_low(LOGGED)),
        *(
            ("ProcessCreate", command("a.exe", "") | {"Image": image}, tag)
            for image, tag in (
                (r"C:\a\svchost.exe", "T1036.005"),
                (r"D:\Windows\System32\lsass.exe", "T1036.005"),
                (r"C:\Windows\SysWOW64\dllhost.exe", not_low("")),
                (r"C:\Windows\SysArm32\dllhost.exe", not_low("")),
                (r"\Device\a\Windows\System32\svchost.exe", not_low("")),
                (r"C:\a\mysvchost.exe", not_low("")),
            )
        ),
        ("ProcessCreate", command("AnyDesk.exe", ""), "T1219.002"),
        ("ProcessCreate", command("a.exe", "") | {"Product": "Rclone"}, "T1567.002"),
        (
            "ProcessCreate",
            command("a.exe", "") | {"Product": "PuTTY suite"},
            not_low(""),
        ),
        ("ProcessCreate", command("a.exe", "--remote-debugging-port=1"), "T1539"),
        (
            "ProcessAccess",
            {"SourceImage": BUILD, "GrantedAccess": "0x1fffff", "CallTrace": NTDLL},
            None,
        ),
        (
            "ProcessAccess",
            {"SourceImage": BUILD, "GrantedAccess": "0x1f3fff", "CallTrace": UNKNOWN},
            LOGGED,
        ),
        (
            "ProcessAccess",
            {
                "SourceImage": CHOCOLATEY,
                "GrantedAccess": "0x1fffff",
                "CallTrace": NTDLL,
            },
            None,
        ),
        (
            "ProcessAccess",
            {"SourceImage": DROPPED, "GrantedAccess": "0x1fffff", "CallTrace": NTDLL},
            LOGGED,
        ),
        (
            "NetworkConnect",
            {"Image": SVCHOST, "DestinationPort": "5985", "Protocol": "tcp"},
            high_alone(""),
        ),
        (
            "NetworkConnect",
            {"Image": "System", "DestinationPort": "5985", "Protocol": "tcp"},
            high_alone(""),
        ),
        (
            "NetworkConnect",
            {"Image": BUILD, "DestinationPort": "5985", "Protocol": "udp"},
            high_alone(""),
        ),
        (
            "NetworkConnect",
            {"Image": BUILD, "DestinationPort": "5985", "Protocol": "tcp"},
            levels("T1021.006", "T1021.006", ""),
        ),
        (
            "FileCreateStreamHash",
            {"TargetFilename": rf"{SAVED}.exe:Zone.Identifier"},
            LOGGED,
        ),
        (
            "FileCreateStreamHash",
            {"TargetFilename": rf"{SAVED}.reg:Zone.Identifier"},
            LOGGED,
        ),
        (
            "FileCreateStreamHash",
            {"TargetFilename": rf"{SAVED}.txt:Zone.Identifier"},
            high_alone(LOGGED),
        ),
        (
            "FileCreateStreamHash",
            {"TargetFilename": rf"{SAVED}.txt:a"},
            levels("T1564.004", "T1564.004", LOGGED),
        ),
        (
            "FileCreateStreamHash",
            {"TargetFilename": rf"{SAVED}.exe"},
            high_alone(LOGGED),
        ),
        (
            "RegistryEvent",
            {"TargetObject": ACCOUNTS, "Image": LSASS},
            high_alone("T1003.002"),
        ),
        ("RegistryEvent", {"TargetObject": ACCOUNTS, "Image": BUILD}, "T1003.002"),
        ("RegistryEvent", {"TargetObject": rf"{SERVICE}\FailureCommand"}, LOGGED),
        (
            "RegistryEvent",
            {"TargetObject": rf"{SERVICE}\Parameters\a"},
            high_alone(LOGGED),
        ),
        ("RegistryEvent", {"TargetObject": FIREWALL_APPS}, "T1686.003"),
        ("FileCreate", {"TargetFilename": r"C:\a\Downloads\a.ps1"}, "T1059.001"),
        ("FileCreate", {"TargetFilename": r"C:\a\Desktop\a.docm"}, "T1059.005"),
        ("FileCreate", {"TargetFilename": r"C:\a\a.rtf"}, ""),
        ("FileCreate", {"TargetFilename": SENSOR, "Image": FAKE_SENSOR}, "T1685"),
        ("FileCreate", {"TargetFilename": SENSOR, "Image": MPCMDRUN}, None),
        (
            "FileDeleteDetected",
            {"TargetFilename": SENSOR, "Image": FAKE_SENSOR},
            not_low("T1685"),
        ),
        ("FileDeleteDetected", {"TargetFilename": SENSOR, "Image": MPCMDRUN}, None),
        (
            "ProcessAccess",
            {"SourceImage": TEAMS, "GrantedAccess": "0x1fffff", "CallTrace": NTDLL},
            high_alone("T1036"),
        ),
        (
            "FileExecutableDetected",
            {"Image": r"C:\Windows\System32\at.exe"},
            not_low("T1053.002"),
        ),
        ("FileExecutableDetected", {"Image": r"C:\a\netstat.exe"}, None),
        ("ProcessCreate", command("rundll32.exe", COMSVCS), "T1003.001"),
        ("ProcessCreate", command("net.exe", "user a b /add"), "T1136.001"),
        ("ProcessCreate", command("net1.exe", "user a b /add /dom"), "T1136.002"),
        ("ProcessCreate", command("net.exe", "user"), "T1087.001"),
        ("ProcessCreate", command("netstat.exe", "-ano"), "T1049"),
        ("ProcessCreate", stored("CDB.Exe", "-cf a.wds -o a.exe"), "T1218"),
        ("ProcessCreate", command("a.exe", "--id 7cbd1", EXPLORER), not_low("T1204")),
        ("ProcessCreate", command("pwsh.exe", "-File a.ps1"), "T1059.001"),
        ("ProcessCreate", command("at.exe", "\\\\a 12:00 a.exe"), "T1053.002"),
        ("ProcessCreate", command("cmd.exe", r"/c dir C:\a"), "T1083"),
        ("ProcessCreate", command("whoami.exe", "", EXPLORER), "T1033"),
        ("ProcessCreate", command("a.exe", "--tools", EXPLORER), not_low("T1204")),
        ("ProcessAccess", {"TargetImage": LSASS, "GrantedAccess": "0x1"}, "T1003.001"),
        ("CreateRemoteThread", {"SourceImage": r"D:\a.exe"}, LOGGED),
        ("FileCreate", {"Image": REMOTING, "TargetFilename": POLICY_TEST}, "T1059.001"),
        ("FileCreate", policy_test(r"NT AUTHORITY\SYSTEM"), None),
        ("FileCreate", policy_test(r"NT AUTHORITY\SYSTEM", "SystemTemp"), None),
        ("FileCreate", policy_test(r"EXAMPLE\a"), high_alone("T1059.001")),
        ("FileCreate", policy_test(r"EXAMPLE\a", ending="exe"), LOGGED),
        ("FileDeleteDetected", policy_test("a"), high_alone(LOGGED)),
        ("FileDeleteDetected", policy_test("a", "SystemTemp"), high_alone(LOGGED)),
        ("FileDeleteDetected", policy_test("a", ending="bat"), not_low(LOGGED)),
        ("FileCreate", {"Image": SXS_SHELL, "TargetFilename": STARTUP}, "T1547.001"),
        ("ProcessCreate", svchost(r"C:\Windows\System32\services.exe"), None),
        ("ProcessCreate", svchost(WORD), "T1137"),
        ("ProcessCreate", sandboxed(r"C:\Windows\System32\whoami.exe"), "T1033"),
        ("ProcessCreate", sandboxed(WINDOWS_APP), None),
        (
            "RegistryEvent",
            {
                "TargetObject": rf"{RUN}\ShellBrowser",
                "Image": r"C:\Windows\explorer.exe",
            },
            "T1547.001",
        ),
        (
            "RegistryEvent",
            {"TargetObject": rf"{RUN}\a\services\BITS\Start", "Details": MANUAL},
            "T1547.001",
        ),
        (
            "RegistryEvent",
            {"TargetObject": TOOLBAR, "Image": r"C:\Windows\explorer.exe"},
            "T1176.001",
        ),
        (
            "ProcessCreate",
            {
                "Image": r"C:\Windows\System32\certutil.exe",
                "OriginalFileName": "CertUtil.exe",
                "ParentImage": MSCORSVW,
            },
            "T1202",
        ),
        (
            "ProcessCreate",
            {
                "Image": NGEN,
                "CommandLine": f"{NGEN} http://a.example.com/a.dll",
                "ParentImage": WORD,
            },
            "T1137",
        ),
        (
            "CreateRemoteThread",
            {"SourceImage": r"C:\Tools\a.exe", "TargetImage": CHROME},
            LOGGED,
        ),
        ("CreateRemoteThread", {"SourceImage": CHROME, "TargetImage": CHROME}, None),
        (
            "CreateRemoteThread",
            {"SourceImage": CHROME_32, "TargetImage": CHROME_32},
            None,
        ),
        (
            "CreateRemoteThread",
            {"SourceImage": CHROME, "TargetImage": r"C:\Tools\a.exe"},
            LOGGED,
        ),
        ("ProcessTampering", {"Image": r"C:\Tools\unknown process.exe"}, ""),
        ("ProcessTampering", {"Image": "<unknown process>"}, None),
        ("ProcessTampering", {"Image": FIREFOX}, ""),
        (
            "FileCreate",
            {"Image": OUTLOOK, "TargetFilename": rf"{OUTLOOK_DATA}\Outlook.xml"},
            None,
        ),
        (
            "FileCreate",
            {"Image": OUTLOOK, "TargetFilename": rf"{OUTLOOK_DATA}\VbaProject.OTM"},
            "T1137",
        ),
        (
            "FileCreate",
            {
                "Image": r"C:\Tools\Outlook.exe",
                "TargetFilename": rf"{OUTLOOK_DATA}\Outlook.xml",
            },
            "T1137",
        ),
        (
            "ProcessAccess",
            {"SourceImage": CODE, "TargetImage": CODE, "GrantedAccess": "0x1401"},
            None,
        ),
        (
            "ProcessAccess",
            {
                "SourceImage": CODE,
                "TargetImage": LSASS,
                "GrantedAccess": "0x1401",
                "CallTrace": NTDLL,
            },
            "T1003.001",
        ),
        (
            "ProcessAccess",
            {
                "SourceImage": ACROBAT,
                "TargetImage": LSASS,
                "GrantedAccess": "0x1401",
                "CallTrace": NTDLL,
            },
            "T1003.001",
        ),
        ("DnsQuery", {"Image": POWERSHELL, "QueryName": "a-digicert.com"}, LOGGED),
        ("DnsQuery", {"Image": POWERSHELL, "QueryName": "a.example.com"}, LOGGED),
        (
            "ProcessCreate",
            {"Image": READER, "CommandLine": "/CR", "ParentImage": WORD},
            "T1137",
        ),
        (
            "ProcessCreate",
            {"Image": r"C:\Windows\System32\powercfg.exe", "ParentImage": WORD},
            "T1137",
        ),
        (
            "ProcessCreate",
            {"Image": MPCMDRUN, "ParentImage": WORD},
            "T1137",
        ),
        (
            "ProcessCreate",
            {"Image": r"C:\Windows\System32\wermgr.exe", "ParentImage": WORD},
            "T1137",
        ),
        ("ProcessCreate", chrome_helper(CHROME), None),
        ("ProcessCreate", chrome_helper(WORD), "T1137"),
        ("ProcessCreate", command("wmic.exe", "process call create a"), "T1047"),
        ("ProcessCreate", command("wmic.exe", "shadowcopy delete"), "T1490"),
        ("ProcessCreate", command("wmic.exe", "process a delete"), "T1047"),
        ("ProcessCreate", stored("gprslt.exe", "/z"), "T1615"),
        ("ProcessCreate", stored("drvqry.exe"), "T1082"),
        ("ProcessCreate", stored("finger.exe", "a@example.com"), "T1105"),
        ("ProcessCreate", stored("PrintBrm.exe", "-b -d a -f b"), "T1105"),
        ("ProcessCreate", {"Image": r"C:\Tools\createdump.exe"}, ""),
        ("ProcessCreate", stored("WerFaultSecure.exe", "/h /pid 1"), "T1685"),
        ("ProcessCreate", command(SETTINGS, "Defender RTP 1"), "T1685"),
        ("ProcessCreate", command("cipher.exe", r"/w:C:\a"), "T1485"),
        ("ProcessCreate", command("conhost.exe", "--headless a.exe"), "T1564.003"),
        (
            "ProcessCreate",
            command("conhost.exe", "--headless --signal 0x1 --server 0x2"),
            "",
        ),
        (
            "ProcessCreate",
            command("pwsh.exe", "[Convert]::FromBase64String('a')"),
            "T1027.010",
        ),
        (
            "ProcessCreate",
            {
                "Image": r"C:\Windows\System32\OpenSSH\sftp.exe",
                "CommandLine": 'sftp -o ProxyCommand="a.exe" .',
            },
            "T1202",
        ),
        ("ProcessCreate", command("reg.exe", r"add HKCU\a /v b /d c"), "T1112"),
        ("ProcessCreate", command("reg.exe", r"delete HKCU\a /f"), "T1112"),
        ("ProcessCreate", command("reg.exe", r"import C:\a.reg"), "T1112"),
        ("ProcessCreate", command("reg.exe", r"export HKCU\a C:\a.reg"), "T1012"),
        (
            "ProcessCreate",
            command("reg.exe", r"query HKCU\Software\Classes\.reg"),
            "T1012",
        ),
        ("ProcessCreate", command("reg.exe", r"add HKCU\a /v b /d /e /f"), "T1112"),
        ("ProcessCreate", command("regedit.exe", r"/s C:\a.reg"), "T1112"),
        ("ProcessCreate", command("regedit.exe", r"/e C:\a.reg HKCU\a"), "T1012"),
        (
            "ProcessCreate",
            command("regedit.exe", r"/s C:\a.txt:b.reg"),
            "T1564.004",
        ),
        ("ProcessCreate", command("regedit.exe", r"/s C:\a.bin:b.reg"), "T1564.004"),
        ("ProcessCreate", command("regedit.exe", r"/s C:\a.txt"), "T1112"),
        ("ProcessCreate", command("regedit.exe", ""), "T1012"),
        (
            "ProcessCreate",
            command(
                "powershell.exe", "New-Service a; [Convert]::FromBase64String('a')"
            ),
            "T1543.003",
        ),
        (
            "ProcessCreate",
            command("powershell.exe", "FromBase64String('a')"),
            "T1027.010",
        ),
        ("ProcessCreate", command("pwsh.exe", "IO.Compression.GzipStream"), "T1027"),
        ("ProcessCreate", command("cmd.exe", "/c tar --gzip -cf a b"), "T1059.003"),
        ("ProcessCreate", command("cmd.exe", "/c a"), "T1059.003"),
        (
            "FileCreate",
            {"Image": r"C:\a\createdump.exe", "TargetFilename": r"C:\a\b.dmp"},
            "",
        ),
        (
            "FileCreate",
            {"Image": r"C:\a\procdump.exe", "TargetFilename": r"C:\a\b.dmp"},
            "T1003.001",
        ),
        ("RegistryEvent", registry(rf"{GUARD}\HVCIMATRequired", OFF), None),
        ("RegistryEvent", registry(rf"{GUARD}\{INTEGRITY}", ON), ""),
        ("RegistryEvent", registry(rf"{GUARD}\{INTEGRITY}", OFF), "T1685"),
        (
            "RegistryEvent",
            registry(
                rf"{CONTROL}\Control\DeviceGuard\Scenarios\{INTEGRITY}",
                kind="DeleteKey",
            ),
            "T1685",
        ),
        (
            "RegistryEvent",
            registry(
                rf"{CONTROL}\Control\DeviceGuard\Scenarios\{INTEGRITY}\Enabled", OFF
            ),
            "T1685",
        ),
        (
            "ProcessCreate",
            command("regedit.exe", r'/e"C:\a.reg" HKCU\a'),
            "T1012",
        ),
        ("ProcessCreate", command("cscript.exe", r"C:\a.vbs"), "T1059"),
        ("ProcessCreate", command("wscript.exe", r"C:\a.js"), "T1059"),
        ("ProcessCreate", command("certutil.exe", "-decode a b"), "T1140"),
        ("ProcessCreate", command("certutil.exe", "-encode a b"), "T1027.013"),
        ("ProcessCreate", command("certutil.exe", "-urlcache -f a b"), "T1105"),
        ("ProcessCreate", command("certutil.exe", '"/decode" a b'), "T1140"),
        (
            "ProcessCreate",
            command("certutil.exe", "-urlcache -f http://a/decode/-encode b"),
            "T1105",
        ),
        ("ProcessCreate", command("certutil.exe", "-addstore root a"), "T1553.004"),
        ("ProcessCreate", command("certutil.exe", "-exportPFX root a b"), "T1552.004"),
        ("ProcessCreate", command("certutil.exe", "-dump a"), "T1202"),
        (
            "ProcessCreate",
            command("netsh.exe", "advfirewall firewall delete rule name=a"),
            "T1686.003",
        ),
        ("ProcessCreate", stored("a.exe", "http://a.example.com"), not_low("")),
        ("ProcessCreate", stored("a.exe", "--replace"), not_low("")),
        (
            "ProcessCreate",
            {"Image": r"C:\Users\Public\a.exe", "CommandLine": "a http://a"},
            "T1036",
        ),
        ("FileCreate", {"TargetFilename": r"C:\Users\Public\a.txt"}, ""),
        ("FileCreate", {"TargetFilename": r"C:\Windows\Temp\a.txt"}, ""),
        ("FileCreate", {"TargetFilename": r"C:\Users\Public\a.bat"}, "T1059.003"),
        ("RegistryEvent", registry(rf"{GUARD}\LsaCfgFlags", OFF), "T1685"),
        ("RegistryEvent", registry(rf"{GUARD}\LsaCfgFlags", ON), None),
        ("RegistryEvent", registry(rf"{GUARD}\a", kind="DeleteValue"), "T1685"),
        ("RegistryEvent", registry(rf"{LSA}\LsaCfgFlags", OFF), "T1685"),
        (
            "RegistryEvent",
            registry(rf"{CONTROL}\Control\DeviceGuard\{VIRTUALIZATION}", OFF),
            "T1685",
        ),
        (
            "RegistryEvent",
            registry(rf"{USER_POLICY}\Windows\PowerShell\ScriptBlockLogging\a", OFF),
            "T1685",
        ),
        (
            "RegistryEvent",
            registry(
                rf"{USER_POLICY}\PowerShellCore\Transcription\a", kind="DeleteValue"
            ),
            "T1685",
        ),
        (
            "RegistryEvent",
            registry(rf"{MACHINE_POLICY}\Windows\PowerShell\ScriptBlockLogging\a", ON),
            "",
        ),
        ("RegistryEvent", registry(rf"{RESTORE}\DisableSR", ON), "T1490"),
        ("RegistryEvent", registry(rf"{RESTORE}\DisableSR", OFF), None),
        ("RegistryEvent", registry(rf"{RESTORE}\DisableSR", kind="DeleteValue"), None),
        ("RegistryEvent", registry(rf"{RESTORE}\DisableConfig", ON), "T1490"),
        ("RegistryEvent", registry(rf"{RESTORE}\LastIndex", ON), None),
        ("RegistryEvent", registry(rf"{SHELL_FOLDERS}\Common Startup"), "T1547.001"),
        ("RegistryEvent", registry(rf"{SHELL_FOLDERS}\Startup"), "T1547.001"),
        (
            "RegistryEvent",
            registry(rf"{VARIABLES}\UserInitMprLogonScript"),
            "T1037.001",
        ),
        ("RegistryEvent", registry(rf"{VARIABLES}\windir"), "T1548.002"),
        ("RegistryEvent", registry(rf"{VARIABLES}\COR_PROFILER_PATH"), "T1574.012"),
        ("RegistryEvent", registry(rf"{PRINTERS}\Drivers\a"), "T1547"),
        ("RegistryEvent", registry(rf"{VARIABLES}\a"), ""),
        ("RegistryEvent", registry(r"HKU\S-1-5-21-1\Volatile Environment\a"), ""),
        ("RegistryEvent", registry(r"HKU\S-1-5-21-1\Software\Environments\a"), None),
        ("RegistryEvent", registry(RUN_BOX, kind="DeleteKey"), "T1070.003"),
        ("RegistryEvent", registry(rf"{RUN_BOX}\a", kind="DeleteValue"), "T1070.003"),
        ("RegistryEvent", registry(rf"{RUN_BOX}\a"), "T1204.004"),
        ("RegistryEvent", registry(HIDDEN_USER, OFF), "T1564.002"),
    ],
)
def test_event_is_logged_or_not(
    level: str, event: str, fields: Mapping[str, str], technique: str | ByLevel | None
) -> None:
    tag = event_tag(sysmon_build.reference(level), event, fields)
    assert_tag(tag, at_level(technique, level))


@pytest.mark.parametrize("level", ["low", "medium"])
@pytest.mark.parametrize(
    ("pipe", "technique"),
    [(r"\remcom_a", "T1570"), (r"\msagent_a", "T1021.002"), (r"\a", None)],
)
def test_a_pipe_has_the_technique_of_its_name(
    level: str, pipe: str, technique: str | None
) -> None:
    fields = {"PipeName": pipe, "EventType": "CreatePipe"}
    tag = event_tag(sysmon_build.reference(level), "PipeEvent", fields)
    assert_tag(tag, technique)


@pytest.mark.parametrize(("level", "technique"), [("medium", None), ("high", LOGGED)])
def test_full_dns_logs_reverse_lookups(level: str, technique: str | None) -> None:
    fields = {"Image": POWERSHELL, "QueryName": "a.example.ip6.arpa"}
    tag = event_tag(sysmon_build.reference(level), "DnsQuery", fields)
    assert_tag(tag, technique)


def trusted_lolbas(root: ET.Element, lolbas: list[tuple[str, str]]) -> list[str]:
    """Return each exclusion made only of image conditions that matches a LOLBAS path.

    One with another field, such as a command line or a target, is judged in
    sysmon/selection.csv instead, bar an integrity level, as any program can start
    another at a lower one. An and rule is judged by the file loaded, or by the
    process opening another, where it has one.
    """
    found = []
    for node in root.iter():
        if node.get("onmatch") != "exclude":
            continue
        for child in node:
            and_rule = child.tag == "Rule" and child.get("groupRelation") == "and"
            group = list(child) if child.tag == "Rule" else [child]
            if and_rule and any(
                c.tag not in IMAGE_FIELDS | {"IntegrityLevel"} for c in group
            ):
                continue
            images = [c for c in group if c.tag in IMAGE_FIELDS]
            if and_rule:
                judged = {"ImageLoaded", "SourceImage"}
                images = [c for c in images if c.tag in judged] or images
            for name, path in lolbas:
                hits = [
                    condition_matches(c.get("condition", "is"), c.text or "", path)
                    for c in images
                ]
                if images and (all(hits) if and_rule else any(hits)):
                    found.append(f"{node.tag}: {name} at {path}")
    return found


CERTUTIL = [("Certutil.exe", r"C:\Windows\System32\certutil.exe")]


@pytest.mark.parametrize(
    ("exclusion", "trusted"),
    [
        ('<Image condition="is">C:\\Windows\\System32\\certutil.exe</Image>', True),
        ('<Image condition="begin with">C:\\Windows\\</Image>', True),
        ('<Image condition="image">certutil.exe</Image>', True),
        ('<Image condition="is">C:\\Program Files\\Vendor\\a.exe</Image>', False),
        (
            '<Rule groupRelation="and"><Image condition="begin with">C:\\Windows\\'
            '</Image><CommandLine condition="is">x</CommandLine></Rule>',
            False,
        ),
        (
            '<Rule groupRelation="and"><Image condition="begin with">C:\\Windows\\'
            '</Image><ParentImage condition="is">C:\\x.exe</ParentImage></Rule>',
            False,
        ),
        (
            '<Rule groupRelation="and"><Image condition="is">C:\\x.exe</Image>'
            '<ImageLoaded condition="begin with">C:\\Windows\\</ImageLoaded></Rule>',
            True,
        ),
        (
            '<Rule groupRelation="and"><SourceImage condition="begin with">'
            'C:\\Windows\\</SourceImage><TargetImage condition="is">C:\\x.exe'
            "</TargetImage></Rule>",
            True,
        ),
        (
            '<Rule groupRelation="and"><SourceImage condition="is">C:\\x.exe'
            '</SourceImage><TargetImage condition="begin with">C:\\Windows\\'
            "</TargetImage></Rule>",
            False,
        ),
        (
            '<Rule groupRelation="or"><Image condition="begin with">C:\\Windows\\'
            '</Image><ImageLoaded condition="is">C:\\x.dll</ImageLoaded></Rule>',
            True,
        ),
        (
            '<Rule groupRelation="and"><Image condition="begin with">C:\\Windows\\'
            "</Image><IntegrityLevel>AppContainer</IntegrityLevel></Rule>",
            True,
        ),
    ],
)
def test_trusted_lolbas_finds_an_exclusion_that_trusts_one(
    exclusion: str, trusted: bool
) -> None:
    root = ET.fromstring(
        f'<ProcessCreate onmatch="exclude">{exclusion}</ProcessCreate>'
    )
    assert bool(trusted_lolbas(root, CERTUTIL)) is trusted


@pytest.mark.parametrize(
    ("condition", "value", "path", "matches"),
    [
        ("is", "C:\\A\\b.exe", "c:\\a\\B.EXE", True),
        ("is", "C:\\A\\b.exe", "C:\\A\\b.exe.bak", False),
        ("image", "b.exe", "C:\\A\\b.exe", True),
        ("image", "b.exe", "C:\\A\\xb.exe", False),
        ("begin with", "C:\\A\\", "C:\\A\\b.exe", True),
        ("begin with", "C:\\A\\", "C:\\AB\\b.exe", False),
        ("end with", "\\b.exe", "C:\\A\\b.exe", True),
        ("is any", "C:\\x.exe;C:\\A\\b.exe", "C:\\A\\b.exe", True),
        ("is any", "C:\\x.exe;C:\\y.exe", "C:\\A\\b.exe", False),
        ("contains", "\\A\\", "C:\\A\\b.exe", True),
        ("contains", " user ", "net.exe user a", True),
        ("contains", " user ", 'net.exe localgroup "a users" b', False),
        ("contains any", 'a\\b ;b"', "C:\\a\\b\\c", False),
        ("excludes any", "b.exe;c.exe", "C:\\A\\b.exe", False),
        ("excludes any", "b.exe;c.exe", "C:\\A\\d.exe", True),
        ("excludes all", "b.exe;c.exe", "C:\\A\\b.exe", True),
        ("is", "C:\\A\\1.2\\b.exe", "C:\\A\\<version>\\b.exe", True),
        ("is", "C:\\A\\1\\2\\b.exe", "C:\\A\\<version>\\b.exe", False),
        ("is any", "C:\\x.exe;C:\\A\\9\\b.exe", "C:\\A\\<v>\\b.exe", True),
        ("image", "b.exe", "C:\\A\\<version>\\b.exe", True),
        ("image", "C:\\A\\1.2\\b.exe", "C:\\A\\<version>\\b.exe", True),
        ("image", "C:\\A\\1.2\\c.exe", "C:\\A\\<version>\\b.exe", False),
        ("begin with", "C:\\A\\9\\", "C:\\A\\<version>\\b.exe", True),
        ("begin with", "C:\\B\\", "C:\\A\\<version>\\b.exe", False),
        ("is", "<unknown process>", "<unknown process>", True),
        ("is", "System", "<unknown process>", False),
    ],
)
def test_condition_matches(
    condition: str, value: str, path: str, matches: bool
) -> None:
    assert condition_matches(condition, value, path) is matches


# The Sysmon event each SigmaHQ Windows log source category reads, and the
# levels that may leave it off.
SIGMA_CATEGORIES = {
    "process_creation": ("ProcessCreate", ()),
    "registry": ("RegistryEvent", ()),
    "file": ("FileCreate", ()),
    "image_load": ("ImageLoad", ()),
    "network_connection": ("NetworkConnect", ()),
    "process_access": ("ProcessAccess", ()),
    "dns_query": ("DnsQuery", ()),
    "pipe_created": ("PipeEvent", ()),
    "create_remote_thread": ("CreateRemoteThread", ()),
    "driver_load": ("DriverLoad", ()),
    "create_stream_hash": ("FileCreateStreamHash", ()),
    "wmi_event": ("WmiEvent", ()),
    "process_tampering": ("ProcessTampering", ()),
    "raw_access_thread": ("RawAccessRead", ("low", "medium")),
}


@pytest.mark.parametrize("category", sorted(SIGMA_CATEGORIES))
@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_sigma_category_has_its_event(
    rendered: dict[str, Path], level: str, category: str
) -> None:
    event, off_at = SIGMA_CATEGORIES[category]
    found = filters(rendered[level])
    include, exclude = found.get((event, "include")), found.get((event, "exclude"))
    # An include filter with no rules logs nothing. An exclude filter alone logs all.
    on = bool(include) or (include is None and exclude is not None)
    assert on or level in off_at, f"{level} leaves {event} off for Sigma {category}"


@pytest.mark.parametrize("name", OVERLAYS)
@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_overlay_never_logs_less(
    rendered: dict[str, Path], tmp_path: Path, level: str, name: str
) -> None:
    out = tmp_path / f"{level}-{name}.xml"
    overlay = sysmon_build.overlay_reference(name, level)
    sysmon_build.compose(rendered[level], overlay, out)
    sysmon_build.validate(out)
    # Sysmon rejects a config with Details (event 13) and NewName (event 14) rules.
    used: set[str] = set()
    for event in ET.parse(out).iter("RegistryEvent"):
        used.update(node.tag for node in event.iter())
    assert "TargetObject" in used
    assert not {"Details", "NewName"} <= used
    before, after = filters(rendered[level]), filters(out)
    for (event, onmatch), rules in before.items():
        if onmatch == "include":
            # Sysmon logs every such event where there are exclusions alone.
            kept = after.get((event, "include"))
            assert kept is not None or (event, "exclude") in after, event
            assert kept is None or rules <= kept, f"{name} drops {event} includes"
        if onmatch == "exclude":
            assert after.get((event, "exclude"), set()) <= rules, (
                f"{name} adds {event} exclusions"
            )


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
@pytest.mark.parametrize(
    ("name", "parent", "technique"),
    [
        ("web", "w3wp.exe", "T1505.003"),
        ("database", "sqlservr.exe", "T1505.001"),
    ],
)
def test_an_overlay_rule_names_the_event_before_the_level_does(
    rendered: dict[str, Path],
    tmp_path: Path,
    level: str,
    name: str,
    parent: str,
    technique: str,
) -> None:
    fields = command("whoami.exe", "", rf"C:\a\{parent}")
    assert_tag(event_tag(rendered[level], "ProcessCreate", fields), "T1033")
    out = tmp_path / f"{level}-{name}.xml"
    overlay = sysmon_build.overlay_reference(name, level)
    sysmon_build.compose(rendered[level], overlay, out)
    assert_tag(event_tag(out, "ProcessCreate", fields), technique)


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_the_developer_overlay_names_what_it_logs(
    rendered: dict[str, Path], tmp_path: Path, level: str
) -> None:
    out = tmp_path / f"{level}.xml"
    overlay = sysmon_build.overlay_reference("developer", level)
    sysmon_build.compose(rendered[level], overlay, out)
    node = r"C:\a\node.exe"
    starts = {"label.exe": "rule=developer_starts", "whoami.exe": "T1033"}
    for name, tag in starts.items():
        found = event_tag(out, "ProcessCreate", command(name, "", node))
        assert tag in str(found), name
    extensions = r"C:\Users\a\.cursor\extensions\extensions.json"
    files = {
        extensions: "T1176.002",
        r"C:\src\.vscode\tasks.json": "rule=developer_editor_task",
        r"C:\src\a.code-workspace": "rule=developer_editor_task",
        r"C:\src\.vscode\mcp.json": "rule=developer_agent_settings",
        r"C:\src\.git\hooks\pre-commit": "rule=developer_git_hook",
        f"{extensions}.bak": None,
        r"C:\src\.git\hooks\pre-commit.sample": None,
    }
    for name, tag in files.items():
        found = event_tag(out, "FileCreate", {"TargetFilename": name})
        assert found is None if tag is None else tag in str(found), name


def test_tool_rejects_a_binary_that_differs_from_its_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / sysmon_build.tool().name).write_bytes(b"other")
    monkeypatch.setattr(sysmon_build, "CACHE", tmp_path)
    with pytest.raises(RuntimeError, match="and the pin is"):
        sysmon_build.tool()
