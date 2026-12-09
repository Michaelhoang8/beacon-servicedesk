"""Record the README demo by driving the real portal and console with Playwright.

    BEACON_STEP_DELAY=0.9 beacon &      # running against the lab DC, freshly seeded
    python scripts/record_demo.py --url http://localhost:8000 --out docs/media
"""

import argparse
import asyncio
import shutil
from pathlib import Path

from playwright.async_api import async_playwright


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--out", default="docs/media")
    p.add_argument("--chrome")
    a = p.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    async with async_playwright() as pw:
        kw = {"executable_path": a.chrome, "args": ["--no-sandbox"]} if a.chrome else {}
        browser = await pw.chromium.launch(**kw)
        ctx = await browser.new_context(viewport={"width": 1600, "height": 900}, record_video_dir=str(out / "raw"),
                                        record_video_size={"width": 1600, "height": 900})
        page = await ctx.new_page()

        async def shot(name):
            await page.screenshot(path=str(out / f"{name}.png"))

        # 1. The console at a glance
        await page.goto(a.url + "/#overview")
        await page.wait_for_timeout(3500)
        await shot("console-overview")

        # 2. Kai is locked out: he types it into the portal and unlocks himself
        await page.goto(a.url + "/portal?as=kandersen")
        await page.wait_for_timeout(1800)
        await page.locator("#q").press_sequentially("I'm locked out of my account", delay=45)
        await page.wait_for_selector("text=Your account is locked", timeout=10000)
        await page.wait_for_timeout(1500)
        await shot("portal-locked")
        await page.click("#preview button")
        await page.wait_for_selector(".req .status.done", timeout=30000)
        await page.wait_for_timeout(2200)

        # 3. A manager asks for a new hire through the catalog
        await page.goto(a.url + "/portal?as=jwhitehorse")
        await page.wait_for_timeout(1500)
        await page.hover(".cat >> nth=2")
        await page.wait_for_timeout(500)
        await page.evaluate("openItem('onboard')")
        await page.wait_for_timeout(700)
        await page.fill("[name=first_name]", "Amara")
        await page.fill("[name=last_name]", "Nwosu")
        await page.select_option("[name=department]", "Field Operations")
        await page.fill("[name=title]", "Instrumentation Technician")
        await page.select_option("[name=manager]", "jwhitehorse")
        await page.wait_for_timeout(900)
        await shot("portal-onboarding-form")
        await page.click("text=Submit request")
        await page.wait_for_timeout(2500)

        # 4. Over to the service desk: approve and watch the workflow hit Active Directory
        await page.goto(a.url + "/#automations")
        await page.wait_for_timeout(2000)
        await page.click("text=Approve as jwhitehorse >> nth=0")
        await page.wait_for_function("() => document.querySelectorAll('.run')[0]?.querySelectorAll('.node.done').length >= 3",
                                     timeout=30000)
        await page.wait_for_timeout(1800)
        await shot("console-automations")

        # 5. The new account really exists in AD with its role-based groups
        await page.goto(a.url + "/#directory")
        await page.wait_for_timeout(1500)
        await page.fill("#ds", "nwosu")
        await page.wait_for_timeout(1300)
        await page.click(".person >> nth=0")
        await page.wait_for_timeout(2600)
        await shot("console-user")

        # 6. Queue and a P1 security incident
        await page.goto(a.url + "/#queue")
        await page.wait_for_timeout(1800)
        await shot("console-queue")
        await page.click("tr.click >> nth=0")
        await page.wait_for_timeout(2600)
        await shot("console-ticket")
        await page.click(".x")

        # 7. Directory hygiene
        await page.goto(a.url + "/#hygiene")
        await page.wait_for_timeout(3000)
        await shot("console-hygiene")
        await page.goto(a.url + "/#devices")
        await page.wait_for_timeout(2500)
        await shot("console-devices")

        video = page.video
        await ctx.close()
        await browser.close()
        shutil.move(await video.path(), out / "demo.webm")
        shutil.rmtree(out / "raw", ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
