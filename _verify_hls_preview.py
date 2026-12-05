#!/usr/bin/env python3
"""Verify segmented MP4 admin preview end-to-end."""
import json
import os
import re
import time
import urllib.request
from pathlib import Path

key = os.environ.get("API_KEY", "").strip().strip('"').strip("'")
if not key:
    text = Path.home().joinpath("terabridge-api/.env").read_text(encoding="utf-8")
    key = re.search(r"^API_KEY=(.*)$", text, re.M).group(1).strip().strip('"').strip("'")

fs_id = "306736875871041"
base = "http://127.0.0.1:8000"


def get(url: str, headers: dict | None = None, follow: bool = False):
    req = urllib.request.Request(url, headers=headers or {})
    # no redirects
    opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
    if not follow:
        class NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        opener = urllib.request.build_opener(NoRedir)
    with opener.open(req, timeout=60) as r:
        return r.status, r.read(), dict(r.headers)


st, body, _ = get(
    f"{base}/api/admin/cloudvids/preview_url?fs_id={fs_id}&account_id=active",
    {"X-API-Key": key},
)
d = json.loads(body)
print("preview", st, d)
assert d.get("mode") == "segmented_mp4", d
assert d.get("url", "").startswith("/api/admin/cloudvids/playlist.json"), d

st, body, _ = get(base + d["url"])
pl = json.loads(body)
print(
    "playlist",
    st,
    "segments",
    len(pl.get("segments") or []),
    "duration",
    pl.get("duration"),
)
assert pl.get("status") == "success" and len(pl["segments"]) > 2

total = 0
t0 = time.perf_counter()
for i, seg in enumerate(pl["segments"][:3]):
    st, b, hdr = get(base + seg["url"])
    ctype = hdr.get("Content-Type") or hdr.get("content-type")
    is_mp4 = b[4:8] == b"ftyp"
    print(
        f"seg[{i}]",
        st,
        "bytes",
        len(b),
        "ctype",
        ctype,
        "mp4",
        is_mp4,
        "dur",
        seg.get("duration"),
        "redir",
        hdr.get("Location"),
    )
    assert st == 200 and is_mp4 and len(b) > 1000
    assert not (hdr.get("Location") or hdr.get("location"))
    total += len(b)
elapsed = time.perf_counter() - t0
print(f"ok {total} bytes / 3 clips in {elapsed:.2f}s")
