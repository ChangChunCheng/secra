"""End-to-end tests for the notifications redesign.

The @no_creds suite verifies UI structure without sending real notifications.
The @with_creds suite (added later) will exercise the real Test buttons once
the owner provides credentials via env vars.

Run:
    uv run pytest -m no_creds -v
"""

import pytest
from playwright.sync_api import Page, expect

BASE_URL = "http://localhost"
ADMIN_USER = "admin"
ADMIN_PASS = "admin"


def login(page: Page, username: str = ADMIN_USER, password: str = ADMIN_PASS) -> None:
    page.goto(f"{BASE_URL}/login")
    page.locator('input[type="text"]').fill(username)
    page.locator('input[type="password"]').fill(password)
    page.get_by_role("button", name="INITIALIZE_LOGIN").click()
    page.wait_for_url(f"{BASE_URL}/")


@pytest.mark.no_creds
def test_admin_page_split_into_two_zones(page: Page) -> None:
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Header copy from Task 12
    expect(page.get_by_text("Provider Configurations", exact=False).first).to_be_visible()
    expect(page.get_by_text("Channel Types", exact=False).first).to_be_visible()


@pytest.mark.no_creds
def test_email_encryption_renders_as_dropdown(page: Page) -> None:
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Click the first Settings gear in the Provider Configurations zone.
    # Buttons with svg.lucide-settings are the gear/expand toggles on each card.
    page.locator("button:has(svg.lucide-settings)").first.click()

    # The encryption dropdown should be a real <select> with placeholder + 3 options
    expect(page.get_by_text("Encryption", exact=False).first).to_be_visible()

    select = page.locator("select").first
    expect(select).to_be_visible()
    options = select.locator("option")
    # placeholder "— select —" + STARTTLS + SSL + NONE = 4
    assert options.count() >= 4, f"expected >=4 options on encryption dropdown, got {options.count()}"


@pytest.mark.no_creds
def test_toggling_incomplete_provider_shows_toast(page: Page) -> None:
    """Email provider has empty config in fresh DB, so toggling should be blocked."""
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # Wait for the page header to render so the provider list is hydrated.
    expect(page.get_by_text("PROVIDER CONFIGURATIONS", exact=False).first).to_be_visible()

    # The first Disabled toggle is on the Email card, which has empty config —
    # clicking it should surface the "Configure required fields first" toast.
    disabled_toggles = page.get_by_role("button", name="Disabled")
    expect(disabled_toggles.first).to_be_visible()
    disabled_toggles.first.click()

    # Toast appears with the configure-required-fields message
    expect(page.get_by_text("Configure required fields first")).to_be_visible()


@pytest.mark.no_creds
def test_user_email_banner_shows_account_email(page: Page) -> None:
    """User page Email card connect form should show the user's email when filtering allows it.

    On a fresh DB email provider has empty config, so it gets filtered out of the user's
    available providers. This test checks that — when email IS configured — the banner appears.
    Skip when email isn't visible in the available providers list.
    """
    login(page)
    page.goto(f"{BASE_URL}/my/notifications")

    # Find Connect button on EMAIL card if present
    email_connect = (
        page.locator('div', has_text='EMAIL')
        .filter(has_text='email')
        .first.get_by_role("button", name="Connect")
    )
    if email_connect.count() == 0:
        pytest.skip("Email provider not visible in available providers list (config incomplete)")

    email_connect.click()

    # Banner copy from Task 16
    expect(page.get_by_text("Notifications go to your account email", exact=False)).to_be_visible()
    expect(page.get_by_text("admin@secra.local", exact=False)).to_be_visible()


@pytest.mark.no_creds
def test_channel_types_zone_explanation(page: Page) -> None:
    """Slack/Discord/Teams/Webhook live in the Channel Types zone with no admin form."""
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    expect(
        page.get_by_text(
            "This provider type has no admin-side configuration",
            exact=False,
        ).first
    ).to_be_visible()


@pytest.mark.no_creds
def test_status_chip_renders_in_provider_configurations_zone(page: Page) -> None:
    """Email/Telegram/LINE cards should show a status chip (Configured/Incomplete/Hidden)."""
    login(page)
    page.goto(f"{BASE_URL}/admin/notifications")

    # On a fresh DB everything is Hidden (disabled). Match any of the three status labels.
    status_terms = ["Configured", "Incomplete", "Hidden"]
    found = False
    for term in status_terms:
        if page.get_by_text(term, exact=False).count() > 0:
            found = True
            break
    assert found, "Expected at least one status chip (Configured/Incomplete/Hidden) on the page"
