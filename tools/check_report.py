"""Optional browser integration check. Use only bundled synthetic data."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SIZES = [(1440, "en"), (1340, "fr"), (1024, "fr"), (840, "en"), (390, "fr"), (320, "fr")]


def verify(report: Path, binary: str | None, previews: bool) -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=binary)
        for width, lang in SIZES:
            page = browser.new_page(viewport={"width": width, "height": 920}, offline=True)
            errors = []
            page.on("pageerror", lambda e, errors=errors: errors.append(str(e)))
            page.on(
                "console",
                lambda msg, errors=errors: (
                    errors.append(str(msg.text)) if msg.type == "error" else None
                ),
            )
            page.on(
                "request",
                lambda req, errors=errors: (
                    errors.append(str(req.url)) if not req.url.startswith("file:") else None
                ),
            )
            page.goto(report.as_uri())
            page.locator("#" + lang).click()
            assert page.evaluate("document.documentElement.lang") == lang
            assert page.evaluate("document.documentElement.scrollWidth") <= width
            assert page.locator("#total").inner_text() == "2"
            assert page.locator("#detail h3").inner_text().startswith("E0004")
            if previews and width in (1440, 1340):
                name = "replay.png" if lang == "en" else "replay-fr.png"
                page.screenshot(path=str(ROOT / "docs" / name), full_page=True)
            for button in ("button.download", "#json"):
                with page.expect_download() as info:
                    page.locator(button).click()
                download = info.value
                parent = report.parent / "cases" if button == "button.download" else report.parent
                expected = (parent / download.suggested_filename).read_text(encoding="utf-8")
                assert json.loads(Path(download.path()).read_text(encoding="utf-8")) == json.loads(
                    expected
                )
            page.locator("#legend button.released").click()
            assert page.locator("#total").inner_text() == "2"
            page.locator("#protected").check()
            assert page.locator("#total").inner_text() == "0"
            page.locator("#detail button").click()
            assert page.locator("#total").inner_text() == "18"
            page.locator("#focus").click()
            assert page.locator("#total").inner_text() == "1"
            page.locator("#protected").uncheck()
            page.locator("#category").select_option("clear")
            assert page.locator("#total").inner_text() == "13"
            page.locator("#coverage summary").click()
            assert page.locator("#counts").is_visible()
            assert not errors, errors
            print(f"{browser.version} · {width}px · {lang} · OK")
            page.close()
        browser.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", help="local executable, defaults to Playwright Chromium")
    parser.add_argument("--previews", action="store_true", help="refresh synthetic README images")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "demo"
        subprocess.run(
            [sys.executable, "-m", "soc", "demo", "--out", str(out)], cwd=ROOT, check=True
        )
        verify(out / "report.html", args.chromium, args.previews)


if __name__ == "__main__":
    main()
