"""End-to-end browser test: register, upload, view, share, revoke, lock out.

Runs a real threaded server and drives Chromium through the UI, with CSRF and
the page CSP enforced exactly as in production. Skipped when Playwright or a
Chromium build is unavailable; CI installs both in the `e2e` job.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpers import sample_png  # noqa: E402

pytestmark = pytest.mark.e2e

PASSWORD = "correct horse battery"
IMAGE_PASS = "a very secret image passphrase"


def _new_user_page(browser, base_url: str, username: str, problems: list[str]):
    context = browser.new_context(base_url=base_url)
    page = context.new_page()
    page.on("console", lambda msg: problems.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: problems.append(str(exc)))
    page.goto("/register")
    page.fill("input[name=username]", username)
    page.fill("input[name=password]", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url("**/dashboard")
    return page


def _decrypt_in_viewer(page, form) -> None:
    """Submit a server-side decrypt form; the image opens in the page's viewer."""
    form.locator("button[type=submit]").click()
    page.wait_for_selector("#viewer[open][data-mode='server']")
    page.wait_for_function("() => document.querySelector('#viewer-image').naturalWidth > 0")
    assert "Decrypted on the server" in page.inner_text("#viewer .viewer-foot")
    page.click("#viewer [data-close]")


def test_share_then_revoke_locks_the_recipient_out(live_server, browser, tmp_path) -> None:
    problems: list[str] = []
    image = tmp_path / "holiday.png"
    image.write_bytes(sample_png())

    bob = _new_user_page(browser, live_server, "bob", problems)
    alice = _new_user_page(browser, live_server, "alice", problems)

    # Alice uploads an image with a passphrase.
    alice.wait_for_function("() => !document.querySelector('#mode-browser').disabled")
    alice.check("#mode-server")
    alice.set_input_files("input[name=image]", str(image))
    alice.select_option("#algorithm-select", "AES-GCM")
    alice.fill("#passphrase-field input", IMAGE_PASS)
    alice.click("text=Encrypt and store")
    assert "Image encrypted and stored" in alice.inner_text(".flash-stack")
    card = alice.locator(".vault-list > .asset-list .asset-card").first
    assert "holiday.png" in card.inner_text()

    # ...views it...
    view_form = card.locator("form[action$='/decrypt']")
    view_form.locator("input[name=passphrase]").fill(IMAGE_PASS)
    _decrypt_in_viewer(alice, view_form)

    # ...and shares it with Bob through the share dialog.
    card.locator("details.tile-manage").evaluate("d => d.open = true")
    card.locator("button.share-open").click()
    alice.fill("#share-form input[name=username]", "bob")
    alice.fill("#share-passphrase-field input", IMAGE_PASS)
    alice.click("#share-form button[type=submit]")
    assert "Shared with bob" in alice.inner_text(".flash-stack")

    # Bob sees it in his inbox and can decrypt it with his own password.
    bob.reload()
    inbox_card = bob.locator(".shared-inbox .asset-card").first
    assert "From alice" in inbox_card.inner_text()
    bob_form = inbox_card.locator("form")
    bob_form.locator("input[name=private_key_passphrase]").fill(PASSWORD)
    _decrypt_in_viewer(bob, bob_form)

    # Alice revokes. Bob still has the old page open and tries again.
    alice.locator("details.tile-manage").first.evaluate("d => d.open = true")
    alice.locator(".recipient-row", has_text="bob").locator("button", has_text="Revoke").click()
    assert "Share revoked" in alice.inner_text(".flash-stack")

    bob_form.locator("input[name=private_key_passphrase]").fill(PASSWORD)
    with bob.expect_navigation():
        bob_form.locator("button[type=submit]").click()
    assert "do not have access" in bob.inner_text(".flash-stack")

    bob.reload()
    assert bob.locator(".shared-inbox .asset-card").count() == 0
    assert "Nothing shared yet" in bob.inner_text(".shared-inbox")

    assert problems == [], problems
