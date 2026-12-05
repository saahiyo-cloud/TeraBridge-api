#!/usr/bin/env bash
set -euo pipefail
cd ~/terabridge-api
API_KEY="$(python3 - <<'PY'
from pathlib import Path
import re
t = Path('.env').read_text()
print(re.search(r'^API_KEY=(.*)$', t, re.M).group(1).strip().strip('"').strip("'"))
PY
)"
echo "=== recent logs ==="
sudo docker logs terabridge-api --since 20m 2>&1 | grep -iE 'cloudvids/stream|preview|Upstream|502|504' | tail -30 || true
echo "=== preview_url ==="
PREV="$(curl -sS -m 30 -H "X-API-Key: $API_KEY" "http://127.0.0.1:8000/api/admin/cloudvids/preview_url?fs_id=372803738778328&account_id=active")"
echo "$PREV"
URL="$(python3 - <<PY
import json
print(json.loads('''$PREV''')['url'])
PY
)"
echo "=== stream first 64KB with Range ==="
curl -sS -m 60 -D /tmp/stream_headers.txt -o /tmp/stream_chunk.bin -H "Range: bytes=0-65535" "http://127.0.0.1:8000${URL}" || echo "curl_exit=$?"
echo "headers:"
head -20 /tmp/stream_headers.txt
echo "bytes: $(wc -c </tmp/stream_chunk.bin)"
echo "=== public stream timing from host ==="
/usr/bin/time -f 'time=%e s' curl -sS -m 90 -o /tmp/stream_chunk2.bin -w 'http=%{http_code} size=%{size_download} ttfb=%{time_starttransfer}\n' -H "Range: bytes=0-1048575" "http://127.0.0.1:8000${URL}" || true
