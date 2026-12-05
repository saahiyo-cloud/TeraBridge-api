#!/usr/bin/env python3
import asyncio
import urllib.parse

import httpx

from api.routes.admin import BASE_API, UA, _get_account_credentials, qp


async def main() -> None:
    cookies, bds, _ = await _get_account_credentials(None)
    path = "/cloudvids/nomaiseysam_1080hq.mp4"
    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    async with httpx.AsyncClient(headers=headers, cookies=cookies, follow_redirects=True, timeout=60.0) as c:
        url = f"{BASE_API}/api/streaming?{qp()}&path={urllib.parse.quote(path)}&type=M3U8_AUTO_720&bdstoken={bds}"
        text = (await c.get(url)).text
        seg = next(l for l in text.splitlines() if l.startswith("http"))
        print("seg", seg[:160])
    async with httpx.AsyncClient(follow_redirects=True, timeout=30.0) as c2:
        r = await c2.get(seg, headers={"Range": "bytes=0-1023", "User-Agent": UA})
        print("nocookie_seg", r.status_code, r.headers.get("content-type"), len(r.content))


if __name__ == "__main__":
    asyncio.run(main())
