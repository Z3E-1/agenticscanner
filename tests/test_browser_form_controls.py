"""Exercise form extraction against a local DOM, never navigating to a target."""
import json
import os
import subprocess
import sys
import pytest


def test_rendered_form_preserves_enabled_selected_controls(tmp_path):
    # An isolated process avoids other test modules' optional-dependency stubs.
    script = r'''
import asyncio, json
from playwright.async_api import async_playwright
from agenticscanner.tools.browser_automation import ModernWebScanner

async def check():
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            await page.route("**/*", lambda route: route.abort())
            await page.set_content("""<form>
                <select name="colors" multiple>
                    <option selected value="red">Red</option>
                    <option selected value="blue">Blue</option>
                    <option value="green">Green</option>
                    <option selected disabled value="disabled">Disabled</option>
                    <optgroup disabled><option selected value="group">Group</option></optgroup>
                </select>
                <select name="empty" multiple><option value="unused">Unused</option></select>
                <input name="unchecked" type="checkbox" value="no">
                <input name="checked" type="checkbox" checked value="yes">
                <input name="radio" type="radio" value="no">
                <input name="radio" type="radio" checked value="yes">
                <input name="disabled" disabled value="no">
                <fieldset disabled><legend><input name="legend" value="ok"></legend>
                    <input name="fieldset" value="no"></fieldset>
                <input name="blank" value="">
            </form>""")
            forms = await ModernWebScanner()._extract_forms(page)
            print(json.dumps([(item["name"], item["value"]) for item in forms[0]["inputs"]]))
        finally:
            await browser.close()
asyncio.run(check())
'''
    # Keep browser artifacts inside the test's temporary directory rather than
    # depending on the host user's global temp-directory permissions.
    env = dict(os.environ, TEMP=str(tmp_path), TMP=str(tmp_path), TMPDIR=str(tmp_path))
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                            timeout=45, env=env)
    if "No module named 'playwright'" in result.stderr or "Executable doesn't exist" in result.stderr:
        pytest.skip("Offline DOM test requires Playwright and its Chromium installation")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        ["colors", "red"], ["colors", "blue"], ["checked", "yes"],
        ["radio", "yes"], ["legend", "ok"], ["blank", ""],
    ]
