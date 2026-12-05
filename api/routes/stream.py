"""
api/routes/stream.py — HLS streaming proxy routes.

Routes:
  GET /api/stream/manifest       — multivariant master playlist
  GET /api/stream/playlist.m3u8  — alias for manifest
  GET /api/stream/segment        — .ts segment proxy
  GET /api/stream/segment.ts     — alias for segment
"""
import asyncio
import json
import logging
import time
import urllib.parse

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse

from api.auth import check_auth
from api.cache import cache
from api.config import (
    MANIFEST_CACHE_TTL_SECONDS,
    PROXY_ATTEMPT_TIMEOUT_SECONDS,
    PROXY_MAX_RESOLVE_RETRIES,
    REDIRECT_SEGMENTS,
)
from api.middleware import client_ip, request_base_url, validate_safe_outbound_url
from api.rate_limiter import rate_limiter
from api.redis_client import redis_client
from api.signing import make_signed_params, verify_signature
from downloader import UA, VIDEO_EXTS, parse_surl
from api.routes.resolve import resolve_link_with_retry

logger = logging.getLogger("terabridge.routes.stream")
router = APIRouter()

# ── Shared proxy client (injected from index.py at startup) ───────────
_proxy_client: httpx.AsyncClient | None = None

QUALITIES_MAP = {
    "1080p": "M3U8_AUTO_1080",
    "720p":  "M3U8_AUTO_720",
    "480p":  "M3U8_AUTO_480",
    "360p":  "M3U8_AUTO_360",
}

# In-process fallback when Redis is unavailable.
_manifest_l1: dict[str, tuple[float, object]] = {}


def set_proxy_client(client: httpx.AsyncClient):
    global _proxy_client
    _proxy_client = client


def _get_active_client() -> httpx.AsyncClient:
    global _proxy_client
    if _proxy_client is None or _proxy_client.is_closed:
        try:
            from api.index import get_proxy_client
            _proxy_client = get_proxy_client()
        except Exception:
            _proxy_client = httpx.AsyncClient(follow_redirects=True, timeout=120.0)
    return _proxy_client


# ─── /api/stream/manifest ────────────────────────────────────────────

@router.api_route("/api/stream/manifest", methods=["GET", "OPTIONS"])
@router.api_route("/api/stream/playlist.m3u8", methods=["GET", "OPTIONS"])
async def stream_manifest(request: Request):
    ip = client_ip(request)

    # 1. Rate limit (master API key uses a separate higher bucket)
    allowed, limit, bucket = await rate_limiter.allow_request_async(request, ip)
    if not allowed:
        return JSONResponse(
            {"status": "error", "message": "Rate limit exceeded. Try again shortly."},
            status_code=429,
            headers=rate_limiter.get_headers(bucket, max_override=limit, is_blocked=True),
        )

    # 2. Check auth failure lockout
    if not await rate_limiter.is_auth_allowed_async(ip):
        return JSONResponse(
            {"status": "error", "message": "Too many failed authentication attempts. Access temporarily locked."},
            status_code=429,
            headers=rate_limiter.get_auth_headers(ip),
        )

    surl = request.query_params.get("surl") or ""
    fs_id = request.query_params.get("fs_id") or ""
    sig   = request.query_params.get("sig")  or ""
    exp   = request.query_params.get("exp")  or ""
    link  = request.query_params.get("url")  or request.query_params.get("link") or ""

    if not surl and link:
        try:
            surl = parse_surl(link)
        except Exception:
            pass

    is_authorized = (
        (surl and fs_id and sig and verify_signature(surl, fs_id, "manifest", sig, exp))
        or await check_auth(request)
    )
    if not is_authorized:
        await rate_limiter.record_auth_failure_async(ip)
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Invalid signature or authentication."},
            status_code=401,
            headers=rate_limiter.get_headers(ip),
        )

    if not link and surl:
        link = f"https://1024terabox.com/s/{surl}"

    wait_for_transcoding = request.query_params.get("wait") in ("true", "1", "True")
    try:
        file_index = int(request.query_params.get("index", 0))
    except ValueError:
        file_index = 0

    if not link:
        return JSONResponse(
            {"status": "error", "message": "Missing required parameter 'url', 'link' or 'surl'."},
            status_code=400,
        )

    quality = request.query_params.get("quality") or request.query_params.get("type") or ""
    bypass_cache = request.query_params.get("nocache") in ("1", "true", "True")

    try:
        # ── CASE 1: Master multivariant playlist ───────────────────────
        if not quality:
            cache_id = fs_id or str(file_index)
            ready_qualities = None
            if not bypass_cache:
                ready_qualities = _get_manifest_cache(surl, cache_id, "master")
                if not ready_qualities:
                    ready_qualities = cache.get(link, f"qualities:{file_index}", False)

            if not ready_qualities:
                matching_file, resolve_source = _lookup_matching_file(
                    link, surl, fs_id, file_index, wait_for_transcoding
                )
                is_transcoding = False

                if not matching_file:
                    # Cold path: full resolve only when slim/resolve cache miss.
                    res = await resolve_link_with_retry(
                        link, action="s", wait_for_transcoding=wait_for_transcoding
                    )
                    if res.get("errno") != 0:
                        return JSONResponse(
                            {"status": "error", "message": res.get("error", "Resolution error.")},
                            status_code=400,
                        )
                    cache.put(link, "raw:s", wait_for_transcoding, res)
                    resolve_source = "upstream"
                    files = res.get("files", [])
                    matching_file = _pick_file(files, fs_id, file_index)
                    is_transcoding = any(
                        f.get("error") == "transcoding_in_progress" for f in files
                    )
                    if is_transcoding and not any(f.get("stream_ready") for f in files):
                        return JSONResponse(
                            {
                                "status": "transcoding",
                                "message": "HLS manifest is currently transcoding. Try again shortly.",
                            },
                            status_code=202,
                        )

                if not matching_file:
                    return JSONResponse(
                        {"status": "error", "message": "No streamable video files found."},
                        status_code=404,
                    )

                filename = matching_file.get("filename", "")
                if not filename.lower().endswith(VIDEO_EXTS):
                    return JSONResponse(
                        {"status": "error", "message": "Selected file is not a streamable video."},
                        status_code=400,
                    )

                remember_stream_file(surl, matching_file)
                logger.info(
                    "[Manifest] Building master via %s (surl=%s fs_id=%s)",
                    resolve_source,
                    surl,
                    cache_id,
                )

                ttl = 120 if is_transcoding else MANIFEST_CACHE_TTL_SECONDS
                resolved_fs = str(
                    matching_file.get("original_fs_id")
                    or matching_file.get("fs_id")
                    or cache_id
                )

                def _persist_qualities(ready: dict):
                    if not ready:
                        return
                    _save_qualities_to_cache(link, file_index, ready, ttl)
                    _put_manifest_cache(surl, resolved_fs, "master", ready, ttl)
                    if cache_id != resolved_fs:
                        _put_manifest_cache(surl, cache_id, "master", ready, ttl)

                ready_qualities = await _probe_qualities(
                    matching_file,
                    early_return=True,
                    on_complete=_persist_qualities,
                )

                if not ready_qualities:
                    return JSONResponse(
                        {"status": "error", "message": "No streamable qualities are ready."},
                        status_code=404,
                    )

                _persist_qualities(ready_qualities)

            return _build_master_playlist(request, surl, ready_qualities, link=link)

        # ── CASE 2: Specific quality sub-playlist ──────────────────────
        qtype = QUALITIES_MAP.get(quality)
        if not qtype:
            return JSONResponse(
                {"status": "error", "message": f"Unsupported stream quality: {quality}"},
                status_code=400,
            )

        cache_id = fs_id or str(file_index)
        if not bypass_cache:
            cached_m3u8 = _get_manifest_cache(surl, cache_id, quality)
            if isinstance(cached_m3u8, str) and cached_m3u8.startswith("#EXTM3U"):
                return _rewrite_m3u8(request, cached_m3u8)

        matching_file, _src = _lookup_matching_file(
            link, surl, fs_id, file_index, wait_for_transcoding
        )
        if not matching_file:
            res = cache.get(link, "raw:s", wait_for_transcoding) or cache.get(
                link, "s", wait_for_transcoding
            ) or cache.get(link, "both", wait_for_transcoding)
            if not res or (isinstance(res.get("errno"), int) and res.get("errno") != 0):
                res = await resolve_link_with_retry(
                    link, action="s", wait_for_transcoding=wait_for_transcoding, quality=qtype
                )
                if res.get("errno") != 0:
                    return JSONResponse(
                        {"status": "error", "message": res.get("error", "Resolution error.")},
                        status_code=400,
                    )
                cache.put(link, "raw:s", wait_for_transcoding, res)
            matching_file = _pick_file(res.get("files", []), fs_id, file_index)

        if not matching_file:
            return JSONResponse({"status": "error", "message": "File not found."}, status_code=404)

        remember_stream_file(surl, matching_file)

        if matching_file.get("stream_m3u8"):
            m3u8_text = matching_file["stream_m3u8"]
            _put_manifest_cache(surl, cache_id, quality, m3u8_text, MANIFEST_CACHE_TTL_SECONDS)
            return _rewrite_m3u8(request, m3u8_text)

        return await _fetch_quality_playlist(request, matching_file, quality, qtype, surl=surl)

    except Exception as exc:
        logger.exception("Manifest proxy error for link=%s: %s", link, exc)
        return JSONResponse(
            {"status": "error", "message": "Manifest proxy streaming error."},
            status_code=500,
        )


# ─── /api/stream/segment ─────────────────────────────────────────────

@router.api_route("/api/stream/segment",    methods=["GET", "OPTIONS"])
@router.api_route("/api/stream/segment.ts", methods=["GET", "OPTIONS"])
async def stream_segment(request: Request):
    ip = client_ip(request)

    # 1. Media segment rate limiting (master key gets a higher dedicated bucket)
    allowed, limit, bucket = await rate_limiter.allow_media_async(request, ip)
    if not allowed:
        return JSONResponse(
            {"status": "error", "message": "Rate limit exceeded for media streaming. Please slow down."},
            status_code=429,
            headers=rate_limiter.get_headers(bucket, max_override=limit, is_blocked=True),
        )

    # 2. Check auth failure lockout
    if not await rate_limiter.is_auth_allowed_async(ip):
        return JSONResponse(
            {"status": "error", "message": "Too many failed authentication attempts. Access temporarily locked."},
            status_code=429,
            headers=rate_limiter.get_auth_headers(ip),
        )

    url = request.query_params.get("url") or ""
    sig = request.query_params.get("sig") or ""
    exp = request.query_params.get("exp") or ""

    if not url:
        return JSONResponse(
            {"status": "error", "message": "Missing required parameter 'url'."},
            status_code=400,
        )

    if not (sig and verify_signature(url, "", "", sig, exp)) and not await check_auth(request):
        await rate_limiter.record_auth_failure_async(ip)
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Invalid signature or API key."},
            status_code=401,
            headers=rate_limiter.get_headers(ip),
        )

    if not validate_safe_outbound_url(url):
        return JSONResponse(
            {"status": "error", "message": "Forbidden: Invalid stream host destination."},
            status_code=403,
        )

    if REDIRECT_SEGMENTS:
        return RedirectResponse(url=url, status_code=307)

    client = _get_active_client()
    try:
        headers: dict = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
        range_header = request.headers.get("Range")
        if range_header:
            headers["Range"] = range_header

        from downloader import COOKIES_DICT
        req_ctx = client.stream("GET", url, headers=headers, cookies=COOKIES_DICT, timeout=httpx.Timeout(30.0, connect=5.0))
        req = await req_ctx.__aenter__()

        resp_headers: dict = {}
        for key in ("Content-Length", "Content-Type", "Content-Range", "Accept-Ranges"):
            if key in req.headers:
                resp_headers[key] = req.headers[key]
        resp_headers.update({
            "Access-Control-Allow-Origin":  "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
        })

        async def generate():
            try:
                async for chunk in req.aiter_bytes(chunk_size=65536):
                    yield chunk
            finally:
                await req_ctx.__aexit__(None, None, None)

        return StreamingResponse(generate(), status_code=req.status_code, headers=resp_headers)

    except Exception as exc:
        logger.exception("Segment proxy error: %s", exc)
        return JSONResponse(
            {"status": "error", "message": "Segment proxy streaming error."},
            status_code=500,
        )


# ─── Helpers ─────────────────────────────────────────────────────────

_QUALITY_RANK = {"1080p": 0, "720p": 1, "480p": 2, "360p": 3}


def _pick_file(files: list, fs_id: str, file_index: int) -> dict | None:
    if fs_id:
        for f in files:
            if str(f.get("original_fs_id")) == str(fs_id) or str(f.get("fs_id")) == str(fs_id):
                return f
    if files and 0 <= file_index < len(files):
        return files[file_index]
    return None


def _file_meta_key(surl: str, fs_id: str) -> str:
    return f"cache:stream_file:{surl or '_'}|{fs_id or '_'}"


def remember_stream_file(surl: str, file_info: dict | None, ttl: int | None = None) -> None:
    """Persist slim filename/fs_id metadata so signed manifests can skip re-resolve."""
    if not file_info:
        return
    filename = file_info.get("filename") or ""
    if not filename:
        return
    fs_id = str(
        file_info.get("original_fs_id")
        or file_info.get("fs_id")
        or ""
    )
    if not surl and not fs_id:
        return
    meta = {
        "filename": filename,
        "fs_id": file_info.get("fs_id"),
        "original_fs_id": file_info.get("original_fs_id") or file_info.get("fs_id"),
        "stream_ready": bool(file_info.get("stream_ready", True)),
    }
    key = _file_meta_key(surl, fs_id)
    ttl = int(ttl or MANIFEST_CACHE_TTL_SECONDS)
    _manifest_l1[key] = (time.time(), meta)
    if redis_client:
        try:
            redis_client.set(key, json.dumps(meta), ex=ttl)
        except Exception as exc:
            logger.warning("[Manifest] stream_file cache put error: %s", exc)
    # Also index by bare fs_id when surl present (signed URLs always have both).
    if surl and fs_id:
        alt = _file_meta_key("", fs_id)
        _manifest_l1[alt] = (time.time(), meta)
        if redis_client:
            try:
                redis_client.set(alt, json.dumps(meta), ex=ttl)
            except Exception:
                pass


def get_stream_file_meta(surl: str, fs_id: str) -> dict | None:
    if not surl and not fs_id:
        return None
    now = time.time()
    for key in (_file_meta_key(surl, fs_id), _file_meta_key("", fs_id)):
        cached = _manifest_l1.get(key)
        if cached and (now - cached[0]) < MANIFEST_CACHE_TTL_SECONDS:
            val = cached[1]
            if isinstance(val, dict) and val.get("filename"):
                return val
        if redis_client:
            try:
                raw = redis_client.get(key)
                if raw:
                    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
                    val = json.loads(text)
                    if isinstance(val, dict) and val.get("filename"):
                        _manifest_l1[key] = (now, val)
                        return val
            except Exception as exc:
                logger.warning("[Manifest] stream_file cache get error: %s", exc)
    return None


def _lookup_matching_file(
    link: str,
    surl: str,
    fs_id: str,
    file_index: int,
    wait_for_transcoding: bool,
) -> tuple[dict | None, str]:
    """Return (file_meta, source) without hitting Terabox when possible."""
    meta = get_stream_file_meta(surl, fs_id)
    if meta and meta.get("filename"):
        return meta, "stream_file"

    for action in ("raw:s", "s", "raw:both", "both"):
        for wait in (wait_for_transcoding, False, True):
            res = cache.get(link, action, wait)
            if not res:
                continue
            if isinstance(res.get("errno"), int) and res.get("errno") != 0:
                continue
            files = res.get("files") or []
            picked = _pick_file(files, fs_id, file_index)
            if not picked or not picked.get("filename"):
                continue
            normalized = {
                "filename": picked.get("filename"),
                "fs_id": picked.get("fs_id"),
                "original_fs_id": picked.get("original_fs_id") or picked.get("fs_id") or fs_id,
                "stream_ready": picked.get("stream_ready", True),
                "stream_m3u8": picked.get("stream_m3u8"),
                "error": picked.get("error"),
            }
            remember_stream_file(surl, normalized)
            return normalized, f"resolve_cache:{action}"
    return None, "miss"


def _manifest_cache_key(surl: str, fs_id: str, kind: str) -> str:
    return f"cache:manifest:{surl or '_'}|{fs_id or '_'}|{kind or 'master'}"


def _get_manifest_cache(surl: str, fs_id: str, kind: str):
    """Return cached master qualities dict or quality m3u8 text for surl/fs_id."""
    if not surl and not fs_id:
        return None
    key = _manifest_cache_key(surl, fs_id, kind)
    now = time.time()

    cached = _manifest_l1.get(key)
    if cached and (now - cached[0]) < MANIFEST_CACHE_TTL_SECONDS:
        return cached[1]

    if redis_client:
        try:
            raw = redis_client.get(key)
            if raw:
                text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
                if kind == "master":
                    val = json.loads(text)
                else:
                    val = text
                _manifest_l1[key] = (now, val)
                return val
        except Exception as exc:
            logger.warning("[Manifest] Redis get error: %s", exc)
    return None


def _put_manifest_cache(surl: str, fs_id: str, kind: str, value, ttl: int | None = None):
    if not surl and not fs_id:
        return
    key = _manifest_cache_key(surl, fs_id, kind)
    ttl = int(ttl or MANIFEST_CACHE_TTL_SECONDS)
    _manifest_l1[key] = (time.time(), value)
    # Bound L1 growth
    if len(_manifest_l1) > 256:
        oldest = sorted(_manifest_l1.items(), key=lambda kv: kv[1][0])[:64]
        for k, _ in oldest:
            _manifest_l1.pop(k, None)
    if redis_client:
        try:
            payload = json.dumps(value) if kind == "master" else str(value)
            redis_client.set(key, payload, ex=ttl)
        except Exception as exc:
            logger.warning("[Manifest] Redis put error: %s", exc)


async def _proxy_get_with_failover(
    url: str,
    *,
    timeout: float | None = None,
    max_attempts: int | None = None,
) -> httpx.Response:
    """GET via proxy pool; rotate quickly on timeout/transport errors."""
    import downloader as dl
    from api.proxy_manager import proxy_manager

    attempt_timeout = max(3.0, float(timeout or PROXY_ATTEMPT_TIMEOUT_SECONDS))
    default_attempts = max(
        1,
        min(
            PROXY_MAX_RESOLVE_RETRIES,
            proxy_manager.get_healthy_count() or PROXY_MAX_RESOLVE_RETRIES,
        ),
    )
    max_attempts = max(1, int(max_attempts or default_attempts))
    last_exc: Exception | None = None

    for attempt in range(max_attempts):
        async with proxy_manager.acquire_context() as pctx:
            client = pctx.client if pctx and pctx.client else dl.get_session()
            proxy_url = pctx.proxy_url if pctx else None
            try:
                sr = await asyncio.wait_for(
                    client.get(url, timeout=attempt_timeout),
                    timeout=attempt_timeout + 1.0,
                )
                if proxy_url:
                    proxy_manager.mark_success(proxy_url)
                return sr
            except Exception as exc:
                last_exc = exc
                if proxy_url:
                    proxy_manager.mark_failure(
                        proxy_url,
                        reason=f"Stream fetch failed: {exc}",
                        cooldown_seconds=45.0,
                    )
                logger.warning(
                    "[Stream] Proxy attempt %d/%d failed (proxy=%s): %s",
                    attempt + 1,
                    max_attempts,
                    proxy_url,
                    exc,
                )
                if attempt >= max_attempts - 1:
                    break
                continue

    if last_exc:
        raise last_exc
    raise RuntimeError("Stream fetch failed with no proxy attempts")


async def _probe_qualities(
    matching_file: dict,
    *,
    early_return: bool = True,
    on_complete=None,
) -> dict:
    """Probe quality tiers. Optionally return as soon as the first tier is ready.

    Remaining probes keep running in the background; ``on_complete(ready)`` is
    called with the full set when they finish (and immediately with the partial
    set when early_return fires).
    """
    import downloader as dl

    filename = matching_file.get("filename", "")
    my_file_path = dl.ROOT_PATH.rstrip("/") + "/" + filename
    encoded_path = urllib.parse.quote(my_file_path)
    # Cap probe hops so parallel quality checks don't stampede the pool.
    probe_timeout = max(3.0, min(6.0, float(PROXY_ATTEMPT_TIMEOUT_SECONDS)))
    fs_ref = matching_file.get("original_fs_id") or matching_file.get("fs_id")

    async def _check(qname: str, qtype: str):
        url = (
            f"{dl.BASE_API}/api/streaming?{dl.qp()}&path={encoded_path}&type={qtype}"
            f"&bdstoken={dl.BDSTOKEN}&isplayer=1&check_blue=1&clienttype=1&resolution={qname}"
        )
        try:
            sr = await _proxy_get_with_failover(url, timeout=probe_timeout, max_attempts=2)
            if sr.status_code == 200 and "#EXTM3U" in sr.text:
                return qname, {"fs_id": fs_ref}
        except Exception as exc:
            logger.error("[Manifest] Quality %s probe failed: %s", qname, exc)
        return qname, None

    tasks = {
        asyncio.create_task(_check(qn, qt), name=f"probe-{qn}"): qn
        for qn, qt in QUALITIES_MAP.items()
    }
    pending: set[asyncio.Task] = set(tasks)
    ready: dict = {}

    async def _drain(remaining: set[asyncio.Task], acc: dict):
        if remaining:
            done, _ = await asyncio.wait(remaining)
            for t in done:
                try:
                    qn, data = t.result()
                except Exception as exc:
                    logger.error("[Manifest] Quality probe task crashed: %s", exc)
                    continue
                if data:
                    acc[qn] = data
        if on_complete:
            try:
                on_complete(acc)
            except Exception as exc:
                logger.warning("[Manifest] on_complete error: %s", exc)

    while pending:
        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        newly = []
        for t in done:
            try:
                qn, data = t.result()
            except Exception as exc:
                logger.error("[Manifest] Quality probe task crashed: %s", exc)
                continue
            if data:
                newly.append((qn, data))
                ready[qn] = data
        if early_return and newly:
            newly.sort(key=lambda item: _QUALITY_RANK.get(item[0], 99))
            logger.info(
                "[Manifest] Early master with qualities=%s (background=%d)",
                [q for q, _ in newly],
                len(pending),
            )
            snapshot = dict(ready)
            if pending:
                asyncio.create_task(_drain(pending, snapshot))
            elif on_complete:
                try:
                    on_complete(snapshot)
                except Exception:
                    pass
            return snapshot

    return ready


def _save_qualities_to_cache(link: str, file_index: int, ready: dict, ttl: int):
    key = cache.make_key(link, f"qualities:{file_index}", False)
    if redis_client:
        try:
            redis_client.set(f"cache:response:{key}", json.dumps(ready), ex=ttl)
        except Exception as exc:
            logger.warning("[Manifest] Redis cache save error: %s", exc)
    else:
        cache.put(link, f"qualities:{file_index}", False, ready)


def _build_master_playlist(request: Request, surl: str, ready_qualities: dict, link: str = "") -> Response:
    base_url = request_base_url(request)
    playlist = ["#EXTM3U", "#EXT-X-VERSION:3"]
    quality_meta = [
        ("1080p", "4000000", "1920x1080"),
        ("720p",  "2500000", "1280x720"),
        ("480p",  "1200000", "854x480"),
        ("360p",  "600000",  "640x360"),
    ]
    encoded_link = urllib.parse.quote(link) if link else ""
    link_param = f"&url={encoded_link}" if encoded_link else ""
    for qname, bandwidth, res_str in quality_meta:
        if qname in ready_qualities:
            q_fs_id = ready_qualities[qname]["fs_id"]
            signed = make_signed_params(request, surl, q_fs_id, "manifest", kind="manifest")
            stream_url = (
                f"{base_url}/api/stream/playlist.m3u8"
                f"?surl={surl}&fs_id={q_fs_id}&quality={qname}{link_param}&{signed}"
            )
            playlist.append(f"#EXT-X-STREAM-INF:BANDWIDTH={bandwidth},RESOLUTION={res_str}")
            playlist.append(stream_url)
    return Response(
        content="\n".join(playlist),
        media_type="application/x-mpegURL",
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
        },
    )


def _rewrite_m3u8(request: Request, m3u8_text: str) -> Response:
    from api.config import REDIRECT_SEGMENTS
    base_url = request_base_url(request)
    rewritten = []
    has_discontinuity = False
    for line in m3u8_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#EXT-X-DISCONTINUITY"):
            has_discontinuity = True
            rewritten.append(line)
        elif line.startswith("#EXTINF:"):
            # Ensure each standalone chunk is marked as discontinuous so HLS players reset timeline
            if not has_discontinuity:
                rewritten.append("#EXT-X-DISCONTINUITY")
            has_discontinuity = False
            rewritten.append(line)
        elif line.startswith("http://") or line.startswith("https://"):
            has_discontinuity = False
            if REDIRECT_SEGMENTS:
                # Direct CDN streaming: Zero server hops, zero 307 redirect latency.
                # Video chunks are downloaded directly at full line speed from the CDN edge.
                rewritten.append(line)
            else:
                signed = make_signed_params(request, line, "", "", kind="segment")
                proxy_seg = f"{base_url}/api/stream/segment.ts?url={urllib.parse.quote(line, safe='')}&{signed}"
                rewritten.append(proxy_seg)
        else:
            rewritten.append(line)

    return Response(
        content="\n".join(rewritten),
        media_type="application/x-mpegURL",
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
        },
    )


async def _fetch_quality_playlist(
    request: Request,
    matching_file: dict,
    quality: str,
    qtype: str,
    surl: str = "",
) -> Response:
    import downloader as dl

    filename = matching_file.get("filename", "")
    my_file_path = dl.ROOT_PATH.rstrip("/") + "/" + filename
    encoded_path = urllib.parse.quote(my_file_path)

    url = (
        f"{dl.BASE_API}/api/streaming?{dl.qp()}&path={encoded_path}&type={qtype}"
        f"&bdstoken={dl.BDSTOKEN}&isplayer=1&check_blue=1&clienttype=1&resolution={quality}"
    )
    try:
        sr = await _proxy_get_with_failover(url)
    except Exception as exc:
        logger.exception("Quality playlist fetch failed: %s", exc)
        return JSONResponse(
            {"status": "error", "message": "Failed to retrieve stream after proxy failover."},
            status_code=502,
        )

    if sr.status_code != 200 or "#EXTM3U" not in sr.text:
        return JSONResponse(
            {"status": "error", "message": f"Failed to retrieve stream (status={sr.status_code})"},
            status_code=500,
        )

    fs_id = str(matching_file.get("original_fs_id") or matching_file.get("fs_id") or "")
    _put_manifest_cache(surl, fs_id, quality, sr.text, MANIFEST_CACHE_TTL_SECONDS)
    return _rewrite_m3u8(request, sr.text)
