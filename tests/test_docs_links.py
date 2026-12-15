"""Docs hygiene: README rules for PyPI and links that point at real files."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/ahmedelgamal0/fastapi-permission-management"
BLOB = f"{REPO_URL}/blob/main/"
TREE = f"{REPO_URL}/tree/main/"
MARKDOWN = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")), ROOT / "examples/README.md"]
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")


def links(path: Path) -> list[str]:
    return LINK.findall(path.read_text())


def test_readme_is_pypi_safe() -> None:
    text = (ROOT / "README.md").read_text()
    assert len(text.splitlines()) <= 225
    assert "```mermaid" not in text
    assert "<details" not in text
    for target in links(ROOT / "README.md"):
        assert target.startswith("https://"), f"relative link in README: {target}"


@pytest.mark.parametrize("path", MARKDOWN, ids=lambda p: str(p.relative_to(ROOT)))
def test_links_point_to_existing_paths(path: Path) -> None:
    for link in links(path):
        target = link.split("#", 1)[0]
        if not target:
            continue
        if target.startswith((BLOB, TREE)):
            assert (ROOT / target.split("/main/", 1)[1]).exists(), f"{path.name}: {link}"
        elif not target.startswith(("http://", "https://", "mailto:")):
            assert (path.parent / target).exists(), f"{path.name}: {link}"
