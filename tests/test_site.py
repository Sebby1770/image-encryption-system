"""The public site: scripts/build_site.py and what it ships.

The site must run the vault's own browser code (copied unchanged), reference
only files it ships, load nothing from other origins, and publish from main
only. The published lab report must be the same on every build.
"""

from __future__ import annotations

import importlib.util
import json
import re
from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
STATIC_JS = ROOT / "src" / "image_encryption_system" / "static" / "js"


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


build_site = _load_builder()


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("site") / "_site"
    build_site.build(out)
    return out


def test_the_site_ships_the_vaults_browser_code_unchanged(site) -> None:
    for name in build_site.SHARED_JS:
        assert (site / "js" / "vault" / name).read_bytes() == (STATIC_JS / name).read_bytes()


def test_covers_sample_and_lab_report_are_built(site) -> None:
    covers = json.loads((site / "assets" / "covers" / "index.json").read_text())
    assert [cover["palette"] for cover in covers] == ["dusk", "alpine", "desert", "ocean"]
    for cover in covers:
        with Image.open(site / "assets" / "covers" / f"{cover['palette']}.png") as image:
            assert image.size == (960, 640)
            assert image.mode == "RGB"
    with Image.open(site / "assets" / "sample.jpg") as image:
        assert image.format == "JPEG"

    summary = json.loads((site / "lab" / "summary.json").read_text())
    assert len(summary["results"]) == 11
    report = (site / "lab" / "index.html").read_text()
    for row in summary["results"]:
        assert row["title"] in report
        assert row["verdict_slug"] in {"broken", "leaks", "strong", "committing"}
    verdicts = {row["name"]: row["verdict_slug"] for row in summary["results"]}
    assert verdicts["logistic-xor"] == "broken"
    assert verdicts["aes-gcm"] == "strong"
    assert verdicts["aes-gcm-v4"] == "committing"
    for path in summary["forged"].values():
        with Image.open(BytesIO((site / path).read_bytes())) as image:
            assert image.size == (summary["size"], summary["size"])


def _local_references(html: str) -> list[str]:
    found = re.findall(r'(?:src|href)="([^"]+)"', html)
    return [ref for ref in found if not ref.startswith(("http://", "https://", "#", "mailto:"))]


def test_every_local_reference_and_import_resolves(site) -> None:
    html = (site / "index.html").read_text()
    for ref in _local_references(html):
        target = site / ref.split("#")[0]
        if ref.endswith("/"):
            target = target / "index.html"
        assert target.exists(), ref
    for script in (site / "js").rglob("*.js"):
        for ref in re.findall(r'from "(\.{1,2}/[^"]+)"', script.read_text()):
            assert (script.parent / ref).resolve().exists(), f"{script.name} imports {ref}"
    site_js = (site / "js" / "site.js").read_text()
    for asset in re.findall(r'fetch\(`?"?([a-z][^"`$]+)', site_js):
        assert (site / asset).exists() or "${" in asset, asset


def test_the_page_loads_nothing_from_other_origins(site) -> None:
    html = (site / "index.html").read_text()
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    assert policy, "the page must carry a Content Security Policy"
    directives = dict(part.strip().split(" ", 1) for part in policy.group(1).split(";"))
    assert directives["default-src"] == "'none'"
    assert directives["script-src"] == "'self'"
    assert directives["connect-src"] == "'self'"
    assert directives["form-action"] == "'none'"
    for tag in re.findall(r"<(?:script|link)[^>]+>", html):
        assert "http" not in tag, tag
    assert "<script>" not in html and "style=" not in html
    for script in (site / "js").rglob("*.js"):
        # The SVG namespace is an identifier, not something the page fetches.
        text = script.read_text().replace("http://www.w3.org/2000/svg", "")
        assert not re.search(r"https?://", text), script.name


def test_pages_publishes_from_main_only() -> None:
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text()
    assert re.search(r"push:\s*\n\s*branches:\s*\[main\]", workflow)
    assert "python scripts/build_site.py --out _site" in workflow
    assert "publish_dir: ./_site" in workflow


def test_the_published_lab_report_is_the_same_on_every_build(tmp_path) -> None:
    first = build_site._lab(tmp_path / "a")
    second = build_site._lab(tmp_path / "b")
    assert first == second
    page = (tmp_path / "a" / "lab" / "index.html").read_text()
    assert page == (tmp_path / "b" / "lab" / "index.html").read_text()
    assert "Generated" not in page and 'href="../"' in page
    for name in ("salamander-1.jpg", "salamander-2.jpg"):
        a = (tmp_path / "a" / "assets" / "lab" / name).read_bytes()
        assert a == (tmp_path / "b" / "assets" / "lab" / name).read_bytes()


def test_the_service_worker_is_stamped_and_its_files_exist(site) -> None:
    worker = (site / "sw.js").read_text()
    version = re.search(r'const VERSION = "([0-9a-f]{16})";', worker)
    assert version, "the build must stamp a content hash into sw.js"
    precache = json.loads(re.search(r"const PRECACHE = (\[.*?\]);", worker).group(1))
    assert "index.html" in precache and "assets/covers/dusk.png" in precache
    assert any(name.startswith("js/vault/") for name in precache)
    for name in precache:
        assert name == "./" or (site / name).is_file(), name


def test_the_manifest_and_icons_make_the_site_installable(site) -> None:
    manifest = json.loads((site / "manifest.webmanifest").read_text())
    assert manifest["start_url"] == "./" and manifest["display"] == "standalone"
    sizes = set()
    for icon in manifest["icons"]:
        with Image.open(site / icon["src"]) as image:
            assert f"{image.width}x{image.height}" == icon["sizes"]
            sizes.add(icon["sizes"])
    assert {"192x192", "512x512"} <= sizes
    assert any(icon.get("purpose") == "maskable" for icon in manifest["icons"])
    html = (site / "index.html").read_text()
    assert 'rel="manifest"' in html and "manifest-src 'self'" in html
