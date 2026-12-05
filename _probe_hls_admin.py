#!/usr/bin/env python3
import asyncio
import os
import urllib.parse

import httpx

from api.routes.admin import BASE_API, UA, _get_account_credentials, qp

PATH = "/cloudvids/nomaiseysam_1080hq.mp4"
FS_ID = "372803738778328"


async def main() -> None:
    cookies, bds, _ = await _get_account_credentials(None)
    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    async with httpx.AsyncClient(headers=headers, cookies=cookies, follow_redirects=True, timeout=60.0) as c:
        for stype in ["M3U8_AUTO_720", "M3U8_AUTO_480", "M3U8_AUTO_360", "M3U8_AUTO_1080"]:
            encoded = urllib.parse.quote(PATH)
            url = f"{BASE_API}/api/streaming?{qp()}&path={encoded}&type={stype}&bdstoken={bds}"
            r = await c.get(url)
            text = r.text
            print("===", stype, "http", r.status_code, "ctype", r.headers.get("content-type"), "len", len(text))
            print(text[:300].replace("\n", " | "))
            if "#EXTM3U" in text:
                # fetch first segment host
                for line in text.splitlines():
                    if line.startswith("http"):
                        print("first_seg", line[:120])
                        break
                break

    # progressive stream timing via local API
    api_key = os.environ.get("API_KEY", "")
    async with httpx.AsyncClient(timeout=90.0) as c:
        prev = await c.get(
            "http://127.0.0.1:8000/api/admin/cloudvids/preview_url",
            params={"fs_id": FS_ID, "account_id": "active"},
            headers={"X-API-Key": api_key},
        )
        print("preview", prev.status_code)
        url = prev.json()["url"]
        t0 = __import__("time").perf_counter()
        async with c.stream(
            "GET",
            f"http://127.0.0.1:8000{url}",
            headers={"Range": "bytes=0-1048575"},
        ) as r:
            first = None
            total = 0
            async for chunk in r.aiter_bytes():
                if first is None:
                    first = __import__("time").perf_counter()
                    print("stream_status", r.status_code, "ctype", r.headers.get("content-type"), "ttfb", round((first - t0) * 1000, 1))
                total += len(chunk)
                if total >= 1024 * 1024:
                    break
            print("got_bytes", total, "wall_s", round(__import__("time").perf_counter() - t0, 2))


if __name__ == "__main__":
    asyncio.run(main())
