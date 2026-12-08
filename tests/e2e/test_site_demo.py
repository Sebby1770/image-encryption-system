"""The public site's demo in a real browser, checked against the vault.

The .ies file the page encrypts must open with `ies decrypt`, the PNG it
cloaks must open with `ies uncloak`, a file the CLI made must open on the
page, and the attack section must break the two weak ciphers and not AES-GCM.
"""

from __future__ import annotations

import functools
import http.server
import importlib.util
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from image_encryption_system.cli import main as cli_main
from image_encryption_system.cloak import uncloak

ROOT = Path(__file__).resolve().parents[2]
PASSPHRASE = "a site demo passphrase"

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def site_url(tmp_path_factory) -> Iterator[str]:
    spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
    builder = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(builder)
    out = tmp_path_factory.mktemp("site") / "_site"
    builder.build(out)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(out))
    handler.log_message = lambda *args: None  # type: ignore[method-assign]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()


def _page(browser, errors: list[str]):
    context = browser.new_context(accept_downloads=True, reduced_motion="reduce")
    page = context.new_page()
    page.on("console", lambda message: message.type == "error" and errors.append(message.text))
    page.on("pageerror", lambda error: errors.append(str(error)))
    return context, page


def _download(page, selector: str, target: Path) -> Path:
    with page.expect_download() as info:
        page.click(selector)
    info.value.save_as(target)
    return target


def test_files_made_on_the_site_open_with_the_cli(browser, site_url, tmp_path, capsys) -> None:
    errors: list[str] = []
    context, page = _page(browser, errors)
    page.goto(site_url)
    page.click("#photo-sample")
    page.wait_for_selector("#step-photo[data-done]")
    page.fill("#lock-passphrase", PASSPHRASE)
    page.click("#lock-run")
    page.wait_for_selector("#step-lock[data-done]", timeout=60_000)
    ies_file = _download(page, "#lock-download", tmp_path / "sample.ies")

    page.click("#hide-run")
    page.wait_for_selector("#step-hide[data-done]", timeout=60_000)
    png = _download(page, "#hide-download", tmp_path / "sample.cloaked.png")
    assert "reads back byte for byte" in page.inner_text("#hide-facts")

    page.click("#open-run")
    page.wait_for_selector("#step-open[data-done]", timeout=60_000)
    assert "matches the original byte for byte" in page.inner_text("#open-result")

    # Inside the file: its parts, its fields, and what each kind of tampering meets.
    assert page.is_visible("#anatomy")
    assert "IES1" in page.inner_text("#hexdump")
    fields = page.inner_text("#fields")
    for key in ("key_commitment", "key_wrap.n", "context", "ciphertext_sha256"):
        assert key in fields
    outcomes = {}
    for button in ("bit", "name", "none"):
        page.click(f"#tamper-{button}")
        page.wait_for_function(
            "text => document.querySelector('#tamper-result').textContent.startsWith(text)",
            arg="Opened" if button == "none" else "Refused",
        )
        outcomes[button] = page.inner_text("#tamper-result")
        page.evaluate("document.querySelector('#tamper-result').textContent = ''")
    assert "integrity" in outcomes["bit"]
    assert "key commitment" in outcomes["name"]
    assert "byte for byte" in outcomes["none"]

    # The cloak's trace: three frames with their numbers.
    assert page.is_visible("#trace-strip")
    assert "% of 2×2 blocks changed" in page.inner_text("#trace-diff")
    context.close()
    assert errors == []

    # The CLI opens the page's .ies file and finds the same file in the PNG.
    opened = tmp_path / "opened.jpg"
    assert (
        cli_main(["decrypt", str(ies_file), "--passphrase", PASSPHRASE, "--out", str(opened)]) == 0
    )
    assert opened.read_bytes()[:3] == b"\xff\xd8\xff"
    assert uncloak(png.read_bytes()) == ies_file.read_bytes()
    recovered = tmp_path / "recovered.ies"
    assert cli_main(["uncloak", str(png), "--out", str(recovered)]) == 0
    assert recovered.read_bytes() == ies_file.read_bytes()
    capsys.readouterr()


def test_a_file_the_cli_made_opens_on_the_site(browser, site_url, tmp_path, capsys) -> None:
    from helpers import sample_png

    source = tmp_path / "from-the-cli.png"
    source.write_bytes(sample_png("#3d6b8f"))
    made = tmp_path / "from-the-cli.ies"
    assert cli_main(["encrypt", str(source), "--passphrase", PASSPHRASE, "--out", str(made)]) == 0
    capsys.readouterr()

    errors: list[str] = []
    context, page = _page(browser, errors)
    page.goto(site_url)
    page.set_input_files("#open-input", str(made))
    page.fill("#open-passphrase", "the wrong passphrase")
    page.click("#open-run")
    page.wait_for_selector("#open-result[data-kind='error']")
    assert "does not open this file" in page.inner_text("#open-result")

    page.fill("#open-passphrase", PASSPHRASE)
    page.click("#open-run")
    page.wait_for_selector("#step-open[data-done]", timeout=60_000)
    assert "from-the-cli.png" in page.inner_text("#open-result")
    context.close()
    assert errors == []


def test_the_attack_breaks_the_weak_ciphers_and_not_gcm(browser, site_url) -> None:
    errors: list[str] = []
    context, page = _page(browser, errors)
    page.goto(site_url)
    outcomes = {}
    for cipher in ("logistic", "arnold", "gcm"):
        page.check(f'input[name="weak-cipher"][value="{cipher}"]')
        page.click("#attack-run")
        page.wait_for_function(
            "kind => document.querySelector('#attack-verdict').dataset.kind === kind",
            arg="strong" if cipher == "gcm" else "broken",
        )
        outcomes[cipher] = page.inner_text("#attack-verdict")
        page.evaluate("document.querySelector('#attack-verdict').dataset.kind = ''")
    context.close()
    assert "100.0%" in outcomes["logistic"]
    assert "100.0%" in outcomes["arnold"]
    assert outcomes["gcm"].startswith("Held")
    assert errors == []


def test_after_one_visit_the_demo_works_offline(browser, site_url) -> None:
    errors: list[str] = []
    context = browser.new_context(service_workers="allow", reduced_motion="reduce")
    page = context.new_page()
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(site_url)
    page.wait_for_selector("#offline-note:not([hidden])")
    page.reload()
    page.wait_for_function("() => navigator.serviceWorker.controller !== null")

    context.set_offline(True)
    page.reload()
    page.click("#photo-sample")
    page.wait_for_selector("#step-photo[data-done]")
    page.fill("#lock-passphrase", PASSPHRASE)
    page.click("#lock-run")
    page.wait_for_selector("#step-lock[data-done]", timeout=60_000)
    page.click("#hide-run")
    page.wait_for_selector("#step-hide[data-done]", timeout=60_000)
    page.click("#open-run")
    page.wait_for_selector("#step-open[data-done]", timeout=60_000)
    assert "matches the original byte for byte" in page.inner_text("#open-result")
    context.close()
    assert errors == []
