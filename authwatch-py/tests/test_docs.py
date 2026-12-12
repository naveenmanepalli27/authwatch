"""Checks that the documentation still matches the code and has no broken links or leaked secrets."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
DOCS = ROOT / "docs"
MARKDOWN_FILES = [README, *sorted(DOCS.glob("*.md"))]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def mermaid_blocks(path: Path) -> list[str]:
    return re.findall(r"```mermaid\n(.*?)```", read(path), re.S)


def strip_code_and_comments(text: str) -> str:
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return re.sub(r"```.*?```", "", text, flags=re.S)


def slug(heading: str) -> str:
    """GitHub-style anchor for a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    body = re.sub(r"```.*?```", "", read(path), flags=re.S)
    return {slug(m.group(1)) for m in re.finditer(r"^#{1,6}\s+(.+?)\s*$", body, re.M)}


# --- diagrams ----------------------------------------------------------------

def test_readme_diagram_matches_the_architecture_doc():
    readme, architecture = mermaid_blocks(README), mermaid_blocks(DOCS / "architecture.md")
    assert readme and architecture
    assert readme[0] == architecture[0], "README and docs/architecture.md flowcharts have drifted apart"


@pytest.mark.parametrize("path", MARKDOWN_FILES, ids=lambda p: p.name)
def test_mermaid_blocks_are_non_empty_known_diagrams(path):
    for block in mermaid_blocks(path):
        assert block.strip().split()[0] in {"flowchart", "sequenceDiagram", "stateDiagram-v2"}


def test_architecture_doc_has_flow_sequence_and_state_diagrams():
    kinds = [b.strip().split()[0] for b in mermaid_blocks(DOCS / "architecture.md")]
    assert kinds == ["flowchart", "sequenceDiagram", "stateDiagram-v2"]


# --- links ---------------------------------------------------------------------

@pytest.mark.parametrize("path", MARKDOWN_FILES, ids=lambda p: p.name)
def test_relative_links_and_anchors_resolve(path):
    for target in re.findall(r"\]\(([^)\s]+)\)", strip_code_and_comments(read(path))):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, fragment = target.partition("#")
        destination = path if not file_part else (path.parent / file_part).resolve()
        assert destination.exists(), f"{path.name}: broken link {target}"
        if fragment and destination.suffix == ".md":
            assert fragment in anchors(destination), f"{path.name}: missing anchor {target}"


# --- the docs describe the real code ----------------------------------------------

def test_every_environment_variable_in_the_code_is_documented():
    pattern = re.compile(r"\b(?:AUTHWATCH_[A-Z_]*[A-Z]|DISCORD_WEBHOOK_URL)\b")
    used = set()
    for source in (ROOT / "authwatch").glob("*.py"):
        used |= set(pattern.findall(read(source)))
    assert {"AUTHWATCH_LOG_PATH", "AUTHWATCH_PORT", "AUTHWATCH_LOG_LEVEL", "DISCORD_WEBHOOK_URL"} <= used
    readme = read(README)
    missing = sorted(name for name in used if f"`{name}`" not in readme)
    assert not missing, f"undocumented settings: {missing}"


def test_readme_commands_name_real_modules():
    for module in set(re.findall(r"python -m (authwatch[\w.]*)", read(README))):
        assert (ROOT / (module.replace(".", "/") + ".py")).exists() or (ROOT / module.replace(".", "/") / "__main__.py").exists(), module


def test_sample_incident_report_mentions_every_sample_incident():
    text = read(DOCS / "sample-incident-report.md")
    for expected in ("203.0.113.50", "198.51.100.23", "Password spraying", "Account targeting"):
        assert expected in text


# --- screenshots checklist and interview guide --------------------------------------

def test_screenshots_checklist_lists_numbered_files_and_privacy_checks():
    text = read(DOCS / "screenshots-checklist.md")
    files = re.findall(r"`(\d\d-[a-z0-9-]+\.png)`", text)
    assert len(files) >= 12 and len(set(files)) == len(files)
    assert "Before you share" in text and "webhook" in text.lower()
    for referenced in re.findall(r"docs/images/(\d\d-[a-z0-9-]+\.png)", read(README)):
        assert referenced in files, f"README references {referenced}, which the checklist does not list"
    assert (DOCS / "images").is_dir()


def test_interview_guide_has_many_answered_questions():
    text = read(DOCS / "interview-questions.md")
    blocks = re.findall(r"^\*\*(\d+)\. .+?\*\*.*?\n(.+?)(?=\n\*\*\d+\. |\n## |\Z)", text, re.S | re.M)
    assert len(blocks) >= 20
    assert [int(n) for n, _ in blocks] == list(range(1, len(blocks) + 1))
    assert all(len(answer.split()) >= 25 for _, answer in blocks)


# --- no secrets ------------------------------------------------------------------------

def test_no_real_looking_webhook_urls_anywhere():
    """Scans every text file. Test fixtures that need a fake token include the marker 'not-a-real'."""
    real_looking = re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}", re.I)
    for path in ROOT.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix in {".py", ".md", ".html", ".css", ".txt", ".log", ".ini"}:
            leaks = [m.group(0) for m in real_looking.finditer(read(path)) if "not-a-real" not in m.group(0)]
            assert not leaks, f"possible webhook secret in {path.relative_to(ROOT)}"
