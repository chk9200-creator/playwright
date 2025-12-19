#!/usr/bin/env python3
"""Automate URLhaus URL monitoring and quarantine.

Flow:
1) Open https://urlhaus.abuse.ch/.
2) Click the red "URLhaus database >>" link.
3) Refresh the URL list every 2 minutes until a new URL appears.
4) Open the new URL detail page, copy the URL, and append it to a text file.
5) Download the URL payload, pack + encrypt it, and move it into a Desktop Quarantine folder.

Notes:
- If the Quarantine folder already exists, it is reused (not recreated).
- If no download occurs, the Quarantine folder is still created.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

from playwright.sync_api import Playwright, sync_playwright

URLHAUS_HOME = "https://urlhaus.abuse.ch/"
DEFAULT_REFRESH_SECONDS = 120
URL_LOG_NAME = "urlhaus_urls.txt"


def resolve_quarantine_dir() -> Path:
    home = Path.home()
    desktop = home / "Desktop"
    base = desktop if desktop.exists() else home
    return base / "Quarantine"


def ensure_quarantine_dir(path: Path) -> None:
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)


def append_url_log(quarantine_dir: Path, url: str) -> None:
    log_path = quarantine_dir / URL_LOG_NAME
    timestamp = datetime.now().isoformat(timespec="seconds")
    log_path.write_text("", encoding="utf-8") if not log_path.exists() else None
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(f"[{timestamp}] {url}\n")


def derive_key(password: str) -> bytes:
    return hashlib.sha256(password.encode("utf-8")).digest()


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def encrypt_file(input_path: Path, output_path: Path, password: str) -> None:
    key = derive_key(password)
    raw = input_path.read_bytes()
    encrypted = xor_encrypt(raw, key)
    output_path.write_bytes(base64.b64encode(encrypted))


def pack_and_encrypt(
    source_path: Path,
    quarantine_dir: Path,
    password: str,
) -> Path:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_name = f"urlhaus_payload_{timestamp}.zip"
    encrypted_name = f"{zip_name}.enc"
    temp_dir = Path(tempfile.mkdtemp(prefix="urlhaus_pack_"))
    try:
        zip_path = temp_dir / zip_name
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(source_path, arcname=source_path.name)

        encrypted_path = quarantine_dir / encrypted_name
        encrypt_file(zip_path, encrypted_path, password)
        return encrypted_path
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def get_latest_url_entry(page) -> Optional[Tuple[str, str]]:
    rows = page.locator("table tbody tr")
    if rows.count() == 0:
        return None
    row = rows.first
    link = row.locator("a").first
    if link.count() == 0:
        return None
    href = link.get_attribute("href")
    text = link.inner_text().strip()
    if not href:
        return None
    return text, href


def find_url_in_detail(page) -> Optional[str]:
    candidates = [
        page.locator("tr", has=page.locator("th", has_text=re.compile(r"^URL$", re.I))),
        page.locator("tr", has_text=re.compile(r"\bURL\b", re.I)),
    ]
    for row in candidates:
        if row.count() == 0:
            continue
        link = row.locator("a[href^='http']").first
        if link.count() == 0:
            continue
        return link.inner_text().strip()
    link = page.locator("a[href^='http']").first
    if link.count() == 0:
        return None
    return link.inner_text().strip()


def find_download_link(page) -> Optional[str]:
    link = page.locator("a", has_text=re.compile(r"download", re.I)).first
    if link.count() > 0:
        href = link.get_attribute("href")
        if href:
            return href
    link = page.locator("a[href*='/download/']").first
    if link.count() > 0:
        href = link.get_attribute("href")
        if href:
            return href
    return None


def wait_for_new_url(page, refresh_seconds: int, max_refreshes: Optional[int]) -> Tuple[str, str]:
    initial = get_latest_url_entry(page)
    last_seen = initial[0] if initial else None
    refresh_count = 0

    while True:
        page.wait_for_timeout(refresh_seconds * 1000)
        page.reload()
        latest = get_latest_url_entry(page)
        if latest and latest[0] != last_seen:
            return latest
        refresh_count += 1
        if max_refreshes is not None and refresh_count >= max_refreshes:
            raise TimeoutError("No new URL detected within the max refresh limit.")


def download_payload(page, download_link: str, download_dir: Path) -> Optional[Path]:
    if not download_link:
        return None
    download_dir.mkdir(parents=True, exist_ok=True)

    with page.expect_download() as download_info:
        page.click(f"a[href='{download_link}']")
    download = download_info.value
    suggested = download.suggested_filename
    target = download_dir / suggested
    download.save_as(str(target))
    return target


def run(playwright: Playwright, args: argparse.Namespace) -> int:
    quarantine_dir = Path(args.quarantine_dir).expanduser()
    ensure_quarantine_dir(quarantine_dir)

    browser = playwright.chromium.launch(headless=args.headless)
    context = browser.new_context(accept_downloads=True)
    page = context.new_page()

    try:
        page.goto(URLHAUS_HOME, wait_until="domcontentloaded")
        page.get_by_role("link", name=re.compile(r"URLhaus database", re.I)).click()
        page.wait_for_load_state("domcontentloaded")

        url_text, detail_href = wait_for_new_url(page, args.refresh_seconds, args.max_refreshes)
        detail_link = detail_href
        if detail_link.startswith("/"):
            detail_link = f"{URLHAUS_HOME.rstrip('/')}{detail_link}"
        page.goto(detail_link, wait_until="domcontentloaded")

        url_value = find_url_in_detail(page) or url_text
        append_url_log(quarantine_dir, url_value)

        download_link = find_download_link(page)
        if download_link:
            if download_link.startswith("/"):
                download_link = f"{URLHAUS_HOME.rstrip('/')}{download_link}"
            temp_download_dir = Path(tempfile.mkdtemp(prefix="urlhaus_dl_"))
            try:
                payload_path = download_payload(page, download_link, temp_download_dir)
                if payload_path:
                    pack_and_encrypt(payload_path, quarantine_dir, args.password)
            finally:
                shutil.rmtree(temp_download_dir, ignore_errors=True)
        return 0
    finally:
        context.close()
        browser.close()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="URLhaus monitor and quarantine script.")
    parser.add_argument(
        "--quarantine-dir",
        default=str(resolve_quarantine_dir()),
        help="Directory for the Quarantine folder (default: Desktop/Quarantine).",
    )
    parser.add_argument(
        "--refresh-seconds",
        type=int,
        default=DEFAULT_REFRESH_SECONDS,
        help="Seconds between refreshes (default: 120).",
    )
    parser.add_argument(
        "--max-refreshes",
        type=int,
        default=None,
        help="Optional maximum refresh attempts before exiting.",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("URLHAUS_QUARANTINE_PASSWORD", "urlhaus-quarantine"),
        help="Password used for simple encryption.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run the browser in headless mode.",
    )
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args(sys.argv[1:])
    with sync_playwright() as playwright:
        return run(playwright, args)


if __name__ == "__main__":
    raise SystemExit(main())
