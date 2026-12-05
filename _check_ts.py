#!/usr/bin/env python3
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path

key = re.search(
    r"^API_KEY=(.*)$",
    Path.home().joinpath("terabridge-api/.env").read_text(encoding="utf-8"),
    re.M,
).group(1).strip().strip('"')
base = "http://127.0.0.1:8000"


def get(url: str, headers: dict | None = None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, r.read(), dict(r.headers)


st, body, _ = get(
    base + "/api/admin/cloudvids/preview_url?fs_id=306736875871041&account_id=active",
    {"X-API-Key": key},
)
d = json.loads(body)
print("preview", d)
st, body, hdr = get(base + d["url"])
text = body.decode("utf-8", "replace")
print("manifest_head:")
for ln in text.splitlines()[:16]:
    print(" ", ln[:180])
segs = [ln for ln in text.splitlines() if ln.startswith("/api/admin/cloudvids/segment")]
st, b, hdr = get(base + segs[0])
print("seg", st, "len", len(b), "ctype", hdr.get("Content-Type"), "first", b[:16].hex(), "sync", b[:1] == b"G")
ok = sum(1 for i in range(min(20, len(b) // 188)) if b[i * 188] == 0x47)
print("ts_sync", ok, "of", min(20, len(b) // 188))
cdn = urllib.parse.parse_qs(urllib.parse.urlparse(segs[0]).query)["url"][0]
st2, b2, _ = get(cdn, {"User-Agent": "Mozilla/5.0", "Referer": "https://dm.1024terabox.com/"})
print("cdn", st2, "len", len(b2), "sync", b2[:1] == b"G" if b2 else None, "same_len", len(b2) == len(b))
