"""The committed Sysmon configs match their sources, and the levels stack.

sysmon/selection.csv decides which modules each level merges, and
sysmon/ledger.csv records a decision on every rule the other pinned sources
have that sysmon-modular lacks. These checks fail when a committed config has
drifted, when a pinned source has a module or rule with no row, and when a
heavier level would log less than a lighter one.
"""

import filecmp
import itertools
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import sysmon_build

# Lighter level first: each heavier level logs everything the lighter one does.
STACK = list(itertools.pairwise(sysmon_build.LEVELS))
TIERS = list(sysmon_build.dns_tiers()["tiers"])
TIER_STACK = list(itertools.pairwise(TIERS))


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
def rendered(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Render every level from the selection into a scratch directory."""
    out = tmp_path_factory.mktemp("sysmon")
    paths = {level: out / f"{level}.xml" for level in sysmon_build.LEVELS}
    for level, path in paths.items():
        sysmon_build.render(level, path)
    for tier in TIERS:
        paths[f"dns-{tier}"] = out / f"dns-{tier}.xml"
        sysmon_build.render_dns(tier, paths[f"dns-{tier}"])
    return paths


def rule_names(config: Path) -> list[str]:
    return [node.get("name", "") for node in ET.parse(config).iter()]


def nameless(config: Path) -> str:
    """Return a config's text, comments too, with every rule and group name out.

    The installer pairs a config with its unlabelled copy the same way.
    """
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
    root = ET.parse(config, parser).getroot()
    for node in root.iter():
        node.attrib.pop("name", None)
    return ET.tostring(root, encoding="unicode")


@pytest.fixture(scope="session")
def unlabelled(
    tmp_path_factory: pytest.TempPathFactory,
) -> dict[Path, tuple[Path, Path]]:
    """Render every config without labels, by its place in sysmon/unlabelled.

    Returns:
        The new render and the committed config with labels, by that path.
    """
    out = tmp_path_factory.mktemp("unlabelled")
    found = {}
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sysmon_build, "committed", lambda *, labels: out)
        for path in sysmon_build.write_all(labels=False):
            place = path.relative_to(out)
            found[place] = (path, sysmon_build.SYSMON / place)
    return found


def test_unlabelled_configs_are_current(
    unlabelled: dict[Path, tuple[Path, Path]],
) -> None:
    folder = sysmon_build.committed(labels=False)
    assert {p.relative_to(folder) for p in folder.rglob("*.xml")} == unlabelled.keys()
    for place, (path, _) in unlabelled.items():
        assert filecmp.cmp(path, folder / place, shallow=False), (
            f"sysmon/unlabelled/{place} is stale: run sysmon_build.py render"
        )


def test_unlabelled_configs_differ_in_names_alone(
    unlabelled: dict[Path, tuple[Path, Path]],
) -> None:
    for place, (path, labelled) in unlabelled.items():
        assert nameless(path) == nameless(labelled), f"{place} logs something else"
        for plain, name in zip(rule_names(path), rule_names(labelled), strict=True):
            assert "technique_" not in plain
            if "technique_" in name:
                assert plain.startswith("rule="), f"{place}: {name} became {plain!r}"
            else:
                assert plain == name


def test_plain_rule_names_never_change(
    unlabelled: dict[Path, tuple[Path, Path]],
) -> None:
    # Sites search on these names, and a renamed module file would change one.
    names = {n for path, _ in unlabelled.values() for n in rule_names(path)}
    listed = Path(__file__).with_name("sysmon_rule_names.txt")
    assert sorted(n for n in names if n.startswith("rule=")) == (
        listed.read_text(encoding="utf-8").splitlines()
    ), f"{listed.name} lists other names"


@pytest.mark.parametrize(
    ("name", "plain"),
    [
        ("technique_id=T1003,technique_name=OS Credential Dumping", "rule=include_x"),
        ("technique_id=T1,technique_name=Hide, or seek", "rule=include_x"),
        ("technique_id=T1546,technique_name=Event,rule=AI hooks: Kiro", None),
    ],
)
def test_plain_name(name: str, plain: str | None) -> None:
    found = sysmon_build.plain_name(name, "10_process_access/include_x.xml")
    assert found == (plain or "rule=AI hooks: Kiro")


@pytest.mark.parametrize("tier", TIERS)
def test_dns_reference_is_current(rendered: dict[str, Path], tier: str) -> None:
    assert filecmp.cmp(
        rendered[f"dns-{tier}"], sysmon_build.dns_reference(tier), shallow=False
    ), f"sysmon/dns/hyperi-dns-{tier}.xml is stale: run sysmon_build.py render"


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_level_carries_its_default_dns_tier(
    rendered: dict[str, Path], level: str
) -> None:
    tier = sysmon_build.dns_tiers()["defaults"][level]
    dns_of_level = {
        k: v for k, v in filters(rendered[level]).items() if k[0] == "DnsQuery"
    }
    assert dns_of_level == filters(rendered[f"dns-{tier}"])


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_reference_is_current(rendered: dict[str, Path], level: str) -> None:
    assert filecmp.cmp(rendered[level], sysmon_build.reference(level), shallow=False), (
        f"sysmon/hyperi-sysmon-{level}.xml is stale: "
        "run `uv run --locked python sysmon_build.py render` in test/"
    )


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


@pytest.mark.parametrize(
    ("lighter", "heavier"),
    STACK + [(f"dns-{a}", f"dns-{b}") for a, b in TIER_STACK],
)
def test_heavier_level_logs_what_the_lighter_does(
    rendered: dict[str, Path], lighter: str, heavier: str
) -> None:
    light, heavy = filters(rendered[lighter]), filters(rendered[heavier])
    for event in sorted({event for event, _ in light}):
        included, excluded = (event, "include"), (event, "exclude")
        assert included in heavy or excluded in heavy, (
            f"{heavier} has no {event} filter, and {lighter} has one"
        )
        if included in heavy:
            # An include filter narrows the event, so the heavier one must be wider.
            assert included in light, f"{heavier} narrows {event} with includes"
            assert light[included] <= heavy[included], (
                f"{heavier} drops {event} includes that {lighter} has"
            )
        if included in light and included not in heavy:
            # Only a host can tell whether new excludes hit what the includes logged.
            continue
        assert heavy.get(excluded, set()) <= light.get(excluded, set()), (
            f"{heavier} excludes {event} events that {lighter} logs"
        )


@pytest.mark.parametrize("source", sorted({d.source for d in sysmon_build.ledger()}))
def test_ledger_accounts_for_every_source_rule(source: str) -> None:
    rows = [d.rule for d in sysmon_build.ledger() if d.source == source]
    assert len(rows) == len(set(rows)), f"{source}: a rule is listed twice"
    wanted = sysmon_build.candidates(source)
    assert wanted - set(rows) == set(), f"{source} rules with no ledger row"
    assert set(rows) - wanted == set(), f"ledger rows for rules {source} no longer has"


def test_every_rule_has_an_attack_decision() -> None:
    modules: dict[str, Path] = {}
    for level in sysmon_build.LEVELS:
        modules.update(sysmon_build.level_modules(level))
    for tier in TIERS:
        modules.update(sysmon_build.dns_modules(tier))
    for paths in sysmon_build.overlays().values():
        modules.update({p: sysmon_build.SYSMON / "modules" / p for p in paths})
    rows = sysmon_build.attack_rows()
    assert rows.keys() <= modules.keys(), "attack.csv rows for modules no level merges"
    for module, path in modules.items():
        taken = sysmon_build.label(module, ET.parse(path).getroot())
        assert None not in taken, f"{module}: a rule with no attack.csv row"
        unused = set(range(len(rows.get(module, [])))) - set(taken)
        assert not unused, f"{module}: attack.csv rows no rule takes: {unused}"
    for name in {name for found in rows.values() for _, name in found if name}:
        assert re.fullmatch(
            r"technique_id=T\d{4}(\.\d{3})?,technique_name=\S.*", name
        ), name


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
    ],
)
def test_unlabelled_finds_rules_with_no_technique(
    group: str, rule: str, found: list[str]
) -> None:
    root = ET.fromstring(
        f'<Sysmon><RuleGroup {group}><ProcessCreate onmatch="include">{rule}'
        "</ProcessCreate></RuleGroup></Sysmon>"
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


def condition_matches(condition: str, value: str, path: str) -> bool:
    """Return whether a Sysmon filter condition matches a path, case-insensitively."""
    value, path = value.strip().lower(), path.lower()
    parts = [part.strip() for part in value.split(";") if part.strip()]
    if "<" in path:
        # LOLBAS writes a variable folder as <version>, <username> and the like.
        pattern = r"[^\\]*".join(
            re.escape(piece) for piece in re.split(r"<[^>]*>", path)
        )
        if condition in ("is", "image"):
            return re.fullmatch(pattern, value) is not None
        if condition == "is any":
            return any(re.fullmatch(pattern, part) for part in parts)
    checks = {
        "is": lambda: path == value,
        "is not": lambda: path != value,
        "is any": lambda: path in parts,
        "image": lambda: path == value or path.rsplit("\\", 1)[-1] == value,
        "begin with": lambda: path.startswith(value),
        "not begin with": lambda: not path.startswith(value),
        "end with": lambda: path.endswith(value),
        "not end with": lambda: not path.endswith(value),
        "contains": lambda: value in path,
        "contains any": lambda: any(part in path for part in parts),
        "contains all": lambda: all(part in path for part in parts),
        "excludes": lambda: value not in path,
        # Sysmon does the reverse of what Microsoft's page says for these two.
        "excludes any": lambda: not any(part in path for part in parts),
        "excludes all": lambda: not all(part in path for part in parts),
    }
    return checks[condition]()


@pytest.mark.parametrize(
    "level", list(sysmon_build.LEVELS) + [f"dns-{t}" for t in TIERS]
)
def test_no_exclusion_trusts_a_lolbas_binary(
    rendered: dict[str, Path], level: str
) -> None:
    root = ET.parse(rendered[level]).getroot()
    assert trusted_lolbas(root, sysmon_build.lolbas_paths()) == []


# Any installer can make a folder here that ordinary users can write to.
SHARED_ROOTS = frozenset(
    {"c:\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\"}
)


@pytest.mark.parametrize(
    "level", list(sysmon_build.LEVELS) + [f"dns-{t}" for t in TIERS]
)
def test_no_exclusion_anchors_an_image_at_a_shared_root(
    rendered: dict[str, Path], level: str
) -> None:
    found = [
        f"{event.tag} {node.tag}: {node.text}"
        for event in ET.parse(rendered[level]).getroot().iter()
        if event.get("onmatch") == "exclude"
        for node in event.iter()
        if node.tag in IMAGE_FIELDS
        and node.get("condition") == "begin with"
        and (node.text or "").strip().lower() in SHARED_ROOTS
    ]
    assert found == []


def trusted_lolbas(root: ET.Element, lolbas: list[tuple[str, str]]) -> list[str]:
    """Return each exclusion made only of image conditions that matches a LOLBAS path.

    One with another field, such as a command line or a target, is judged in
    sysmon/selection.csv instead.
    """
    found = []
    for node in root.iter():
        if node.get("onmatch") != "exclude":
            continue
        for child in node:
            and_rule = child.tag == "Rule" and child.get("groupRelation") == "and"
            group = list(child) if child.tag == "Rule" else [child]
            if and_rule and any(c.tag not in IMAGE_FIELDS for c in group):
                continue
            images = [c for c in group if c.tag in IMAGE_FIELDS]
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
        ("excludes any", "b.exe;c.exe", "C:\\A\\b.exe", False),
        ("excludes any", "b.exe;c.exe", "C:\\A\\d.exe", True),
        ("excludes all", "b.exe;c.exe", "C:\\A\\b.exe", True),
        ("is", "C:\\A\\1.2\\b.exe", "C:\\A\\<version>\\b.exe", True),
        ("is", "C:\\A\\1\\2\\b.exe", "C:\\A\\<version>\\b.exe", False),
        ("is any", "C:\\x.exe;C:\\A\\9\\b.exe", "C:\\A\\<v>\\b.exe", True),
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


OVERLAYS = list(sysmon_build.overlays())


@pytest.mark.parametrize("name", OVERLAYS)
def test_overlay_reference_is_current(tmp_path: Path, name: str) -> None:
    out = tmp_path / f"{name}.xml"
    sysmon_build.render_overlay(name, out)
    assert filecmp.cmp(out, sysmon_build.overlay_reference(name), shallow=False), (
        f"overlays/hyperi-overlay-{name}.xml is stale: run sysmon_build.py render"
    )


@pytest.mark.parametrize("name", OVERLAYS)
@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_overlay_never_logs_less(
    rendered: dict[str, Path], tmp_path: Path, level: str, name: str
) -> None:
    out = tmp_path / f"{level}-{name}.xml"
    sysmon_build.compose(rendered[level], sysmon_build.overlay_reference(name), out)
    sysmon_build.validate(out)
    before, after = filters(rendered[level]), filters(out)
    for (event, onmatch), rules in before.items():
        if onmatch == "include" and (event, "include") in after:
            assert rules <= after[(event, "include")], f"{name} drops {event} includes"
        if onmatch == "exclude":
            assert after.get((event, "exclude"), set()) <= rules, (
                f"{name} adds {event} exclusions"
            )


INSTALLER = sysmon_build.SYSMON / "Install-HyperiSysmon.ps1"


@pytest.mark.parametrize(
    ("parameter", "names"),
    [("Overlay", OVERLAYS), ("DnsTier", TIERS), ("AttackLabels", ["on", "off"])],
)
def test_installer_offers_what_the_build_writes(
    parameter: str, names: list[str]
) -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    found = re.search(
        rf"\[ValidateSet\(([^)]*)\)\]\s*\[string(?:\[\])?\]\${parameter}\b", script
    )
    assert found, f"no ValidateSet on -{parameter}"
    assert sorted(re.findall(r"'([^']+)'", found.group(1))) == sorted(names)
