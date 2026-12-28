"""Optional standalone smoke test. Requires Playwright and Chromium. No Pi or live API."""
import json
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

STATIC = Path(__file__).resolve().parents[1] / "havokbox" / "static"


def run(browser):
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.set_default_timeout(3500)
    errors, writes = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    state = dict(phase="recon", cards=[], running=[], jobs=[], findings=[], proposals=[],
                 evidence=[], drift={"learned": True, "items": []})
    hardware_status = 200

    def serve(route):
        path = route.request.url.split("box.test/")[1]
        if route.request.method != "GET":
            writes.append(path)
        if path == "api/state":
            return route.fulfill(json=state)
        if path == "api/hardware":
            return route.fulfill(status=hardware_status, json={"rows": [
                dict(board="Alfa Wi-Fi", status="missing", detail="<b>offline</b>"),
                dict(board="GPS", status="ok", detail="excluded")]})
        if path.startswith("api/"):
            return route.fulfill(json={})
        route.fulfill(path=STATIC / (path or "index.html"))

    page.route("**/*", serve)
    page.goto("https://box.test/")
    page.locator("[data-tab=privacy]").click()
    panel = page.locator("#tab-privacy")
    panel.get_by_text("Quick sweep", exact=True).click()
    expect(panel.locator("input[type=checkbox]")).to_have_count(3)
    panel.locator("input[type=checkbox]").first.check()
    panel.locator("textarea").fill("private observation")
    panel.get_by_text("Check hardware").click()
    expect(panel).to_contain_text("missing · <b>offline</b>")
    expect(panel.locator("b")).to_have_count(0)
    state["drift"]["learned"] = False
    page.evaluate("refresh()")
    expect(panel).to_contain_text("Dashboard context changed")
    with page.expect_download() as download:
        panel.get_by_text("Download report").click()
    report = json.loads(download.value.path().read_text())
    assert report["notes"] == "private observation"
    assert sum(item["reviewed"] for item in report["steps"]) == 1
    assert "GPS" not in str(report)
    assert report["recentContextChanges"]
    assert panel.evaluate("n => n.scrollWidth <= n.clientWidth")
    page.on("dialog", lambda d: d.accept())
    panel.get_by_text("End and erase").click()
    panel.get_by_text("Full sweep", exact=True).click()
    expect(panel.locator("input[type=checkbox]")).to_have_count(6)
    expect(panel.locator("textarea")).to_have_value("")
    hardware_status = 503
    panel.get_by_text("Check hardware").click()
    expect(panel).to_contain_text("Hardware check unavailable")
    hardware_status = 401
    panel.get_by_text("Check hardware").click()
    expect(page.locator("#login")).to_be_visible()
    expect(panel.locator("textarea")).to_have_count(0)
    assert not errors, errors
    assert not writes, writes


if __name__ == "__main__":
    with sync_playwright() as pw:
        run(pw.chromium.launch())
