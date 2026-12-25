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
import os
import re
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

# Probe low tiers first so early_return can ship a small start ladder.
QUALITIES_MAP = {
    "360p":  "M3U8_AUTO_360",
    "480p":  "M3U8_AUTO_480",
    "720p":  "M3U8_AUTO_720",
    "1080p": "M3U8_AUTO_1080",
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

    # 1. Rate limit — HLS playlists are high-frequency (per-quality + ABR).
    # Signed playlists have no API-key header, so the general IP RPM (30)
    # falsely 429s mid-playback. Use the media bucket like segments.
    allowed, limit, bucket = await rate_limiter.allow_media_async(request, ip)
    if not allowed:
        return JSONResponse(
            {"status": "error", "message": "Rate limit exceeded. Try again shortly."},
            status_code=429,
            headers={
                **rate_limiter.get_headers(bucket, max_override=limit, is_blocked=True),
                "Retry-After": "2",
            },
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
                # Pre-fingerprint / pre-height caches can't collapse duplicate or
                # mislabeled Terabox encodes. Force a re-probe so the master stays honest.
                if isinstance(ready_qualities, dict) and ready_qualities:
                    if not all(
                        isinstance(v, dict)
                        and v.get("fingerprint")
                        and int(v.get("height") or 0) > 0
                        for v in ready_qualities.values()
                    ):
                        logger.info(
                            "[Manifest] Ignoring stale qualities cache without fingerprints/height (surl=%s)",
                            surl,
                        )
                        ready_qualities = None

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

                if (
                    matching_file.get("external_fallback")
                    or matching_file.get("transfer_status") == "external_fallback"
                ) and matching_file.get("stream_url"):
                    remember_stream_file(surl, matching_file)
                    try:
                        async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
                            r = await client.get(
                                matching_file["stream_url"],
                                headers={
                                    "User-Agent": (
                                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                                        "Chrome/155.0.0.0 Safari/537.36"
                                    ),
                                    "Referer": "https://teradownloader.pro/",
                                },
                            )
                            r.raise_for_status()
                            return _rewrite_external_fallback_m3u8(request, r.text)
                    except Exception as exc:
                        logger.warning("[Manifest] External fallback stream fetch failed: %s", exc)
                        return JSONResponse(
                            {"status": "error", "message": "Fallback stream unavailable."},
                            status_code=502,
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
                    # Background: cache 360p media playlist + first segment.
                    try:
                        asyncio.create_task(
                            warm_media_playlists(matching_file, surl, ready)
                        )
                    except Exception:
                        pass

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
                # Optional MAP heal only when FMP4_NORMALIZE=true; rewrite always
                # restores per-segment DISCONTINUITY for hybcloud MP4 clips.
                normalized = await _normalize_fmp4_playlist(cached_m3u8)
                return _rewrite_m3u8(request, normalized)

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

        if (
            matching_file.get("external_fallback")
            or matching_file.get("transfer_status") == "external_fallback"
        ) and matching_file.get("stream_url"):
            remember_stream_file(surl, matching_file)
            try:
                async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
                    r = await client.get(
                        matching_file["stream_url"],
                        headers={
                            "User-Agent": (
                                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/155.0.0.0 Safari/537.36"
                            ),
                            "Referer": "https://teradownloader.pro/",
                        },
                    )
                    r.raise_for_status()
                    return _rewrite_external_fallback_m3u8(request, r.text)
            except Exception as exc:
                logger.warning("[Manifest] External fallback sub-playlist fetch failed: %s", exc)
                return JSONResponse(
                    {"status": "error", "message": "Fallback stream unavailable."},
                    status_code=502,
                )

        remember_stream_file(surl, matching_file)

        # Never reuse a single cached stream_m3u8 for every quality rung —
        # resolve often stores the highest-tier playlist on the file object,
        # which poisons ABR when served as 360p/480p.
        return await _fetch_quality_playlist(request, matching_file, quality, qtype, surl=surl)

    except Exception as exc:
        logger.exception("Manifest proxy error for link=%s: %s", link, exc)
        return JSONResponse(
            {"status": "error", "message": "Manifest proxy streaming error."},
            status_code=500,
        )


# ─── /api/stream/segment ─────────────────────────────────────────────

@router.api_route("/api/stream/segment", methods=["GET", "OPTIONS"])
@router.api_route("/api/stream/segment.ts", methods=["GET", "OPTIONS"])
@router.api_route("/api/stream/segment.mp4", methods=["GET", "OPTIONS"])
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

    fmt = (request.query_params.get("fmt") or "").lower()
    part = (request.query_params.get("part") or "").lower()
    want_fmp4 = fmt in ("fmp4", "cmaf", "browser")

    # Browser fMP4 remux needs the full progressive clip — ignore Range / redirects.
    if want_fmp4:
        return await _stream_segment_fmp4(request, url, part)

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
            # Browser-cacheable: signed segment URLs are time-limited; short TTL
            # still cuts repeat fetches during the first buffer window.
            "Cache-Control": "public, max-age=120, stale-while-revalidate=60",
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


async def _fetch_cdn_segment_bytes(cdn_url: str) -> bytes:
    """Download a full Terabox segment body (for fMP4 remux)."""
    from downloader import COOKIES_DICT

    client = _get_active_client()
    upstream = await client.get(
        cdn_url,
        headers={
            "User-Agent": UA,
            "Referer": "https://dm.1024terabox.com/",
        },
        cookies=COOKIES_DICT,
        timeout=httpx.Timeout(45.0, connect=8.0),
    )
    if upstream.status_code >= 400 or not upstream.content:
        raise RuntimeError(f"Upstream segment status={upstream.status_code}")
    return upstream.content


async def _stream_segment_fmp4(request: Request, cdn_url: str, part: str) -> Response:
    """Fetch a clip once, remux to fMP4, return init or media part.

    Init and media for the same CDN URL share one URL-keyed remux cache entry so
    the browser's MAP+media pair does not double-download the clip.
    """
    from api.fmp4_remux import get_cached_parts, get_or_remux

    if part not in ("init", "media", ""):
        return JSONResponse(
            {"status": "error", "message": "Invalid part (use init or media)."},
            status_code=400,
        )

    cached = get_cached_parts(cdn_url)
    try:
        if cached:
            parts, source = cached, "cache"
        else:
            parts, source = await get_or_remux(
                cdn_url,
                lambda: _fetch_cdn_segment_bytes(cdn_url),
            )
    except ValueError as exc:
        # Unsupported payload (not MP4/TS) — 415 so clients can drop fmt=fmp4.
        logger.warning("[fMP4] unsupported segment (%s): %s", type(exc).__name__, exc)
        return JSONResponse(
            {"status": "error", "message": f"fMP4 remux unsupported: {exc}"},
            status_code=415,
        )
    except Exception as exc:
        logger.warning("[fMP4] remux failed (%s): %s", type(exc).__name__, exc)
        status = 502 if "Upstream" in str(exc) else 500
        return JSONResponse(
            {"status": "error", "message": f"fMP4 remux failed: {exc}"},
            status_code=status,
        )

    body = parts.init if part == "init" else parts.media
    remux_header = "fmp4-cache" if source == "cache" else f"fmp4-{source}"
    return Response(
        content=body,
        media_type="video/mp4",
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Cache-Control": "public, max-age=180, stale-while-revalidate=60",
            "Content-Length": str(len(body)),
            "X-TeraBridge-Remux": remux_header,
            "X-TeraBridge-Part": part or "media",
        },
    )


_PREFETCH_REMUX_LIMIT = int(os.environ.get("FMP4_PREFETCH_SEGMENTS", "3"))


async def _prefetch_fmp4_segments(cdn_urls: list[str]) -> None:
    """Background remux for the first N CDN clips so cold play hits cache."""
    from api.fmp4_remux import get_cached_parts, get_or_remux

    for url in cdn_urls[: max(0, _PREFETCH_REMUX_LIMIT)]:
        if not url or get_cached_parts(url):
            continue
        try:
            await get_or_remux(url, lambda u=url: _fetch_cdn_segment_bytes(u))
        except Exception as exc:
            logger.debug("[fMP4] prefetch skipped: %s", exc)


def _schedule_fmp4_prefetch(raw_m3u8: str) -> None:
    """Fire-and-forget remux of the first media URLs in an upstream playlist."""
    urls: list[str] = []
    for line in raw_m3u8.splitlines():
        line = line.strip()
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(line)
        if len(urls) >= _PREFETCH_REMUX_LIMIT:
            break
    if not urls:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.create_task(_prefetch_fmp4_segments(urls))


# ─── Helpers ─────────────────────────────────────────────────────────

# Lower number = preferred for cold start (small segments first).
_QUALITY_RANK = {"360p": 0, "480p": 1, "720p": 2, "1080p": 3}
_FAST_START_QUALITIES = frozenset({"360p", "480p"})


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
    if file_info.get("external_fallback") or file_info.get("transfer_status") == "external_fallback":
        meta["external_fallback"] = True
        meta["transfer_status"] = "external_fallback"
        if file_info.get("stream_url"):
            meta["stream_url"] = file_info["stream_url"]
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
            if picked.get("external_fallback") or picked.get("transfer_status") == "external_fallback":
                normalized["external_fallback"] = True
                normalized["transfer_status"] = "external_fallback"
                if picked.get("stream_url"):
                    normalized["stream_url"] = picked["stream_url"]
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
    capped: bool = False,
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
                if capped:
                    fetch = dl.get_playlist_capped(client, url, timeout=attempt_timeout)
                else:
                    fetch = client.get(url, timeout=attempt_timeout)
                sr = await asyncio.wait_for(fetch, timeout=attempt_timeout + 1.0)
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
            sr = await _proxy_get_with_failover(url, timeout=probe_timeout, max_attempts=2, capped=True)
            if sr.status_code == 200 and "#EXTM3U" in sr.text:
                first_url = _first_media_url(sr.text)
                meta = {
                    "fs_id": fs_ref,
                    # Fingerprint the first CDN clip so duplicate encodes
                    # (common: 720p == 1080p from hybcloud) collapse in the master.
                    "fingerprint": _segment_fingerprint(sr.text),
                }
                ts_size = _cdn_url_ts_size(first_url)
                if ts_size:
                    meta["ts_size"] = ts_size
                dur = _playlist_duration_seconds(sr.text)
                if dur > 0:
                    meta["duration"] = round(dur, 3)
                # Measure real WxH from the first progressive clip — labels
                # like "1080p" are often upscales or twins; RESOLUTION must
                # match pixels the player will actually decode.
                dims = await _probe_cdn_dimensions(first_url)
                if dims:
                    meta.update(dims)
                return qname, meta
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
            # Prefer returning once a low tier is ready so players start on
            # small segments. If only 720/1080 finished first, keep waiting.
            has_fast = any(q in _FAST_START_QUALITIES for q in ready)
            if not has_fast and pending:
                continue
            # Brief grace window so parallel probes (incl. duplicate 1080) land
            # before we build the master — needed for fingerprint dedupe.
            if pending:
                done2, pending = await asyncio.wait(pending, timeout=0.85)
                for t in done2:
                    try:
                        qn, data = t.result()
                    except Exception as exc:
                        logger.error("[Manifest] Quality probe task crashed: %s", exc)
                        continue
                    if data:
                        ready[qn] = data
            newly.sort(key=lambda item: _QUALITY_RANK.get(item[0], 99))
            logger.info(
                "[Manifest] Early master with qualities=%s (background=%d)",
                sorted(ready.keys(), key=lambda q: _QUALITY_RANK.get(q, 99)),
                len(pending),
            )
            snapshot = dict(ready)
            background = dict(ready)
            if pending:
                asyncio.create_task(_drain(pending, background))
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


_URI_ATTR_RE = re.compile(r'(URI=")([^"]+)(")', re.IGNORECASE)


def _playlist_response_headers(*, max_age: int = 45) -> dict:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Cache-Control": f"public, max-age={max_age}, stale-while-revalidate=30",
    }


def _wants_browser_fmp4(request: Request) -> bool:
    fmt = (request.query_params.get("fmt") or "").lower()
    if fmt in ("fmp4", "cmaf", "browser"):
        return True
    player = (request.query_params.get("player") or "").lower()
    return player in ("web", "browser", "hlsjs")


def _proxy_segment_url(request: Request, cdn_url: str, *, part: str | None = None) -> str:
    """Rewrite a CDN media/init URL onto the CORS-safe segment proxy."""
    from api.config import REDIRECT_SEGMENTS

    browser_fmp4 = _wants_browser_fmp4(request)
    # Browser MSE needs our remux proxy — never redirect raw CDN bytes.
    if REDIRECT_SEGMENTS and not browser_fmp4:
        return cdn_url
    signed = make_signed_params(request, cdn_url, "", "", kind="segment")
    path = "/api/stream/segment.mp4" if browser_fmp4 else "/api/stream/segment.ts"
    extra = ""
    if browser_fmp4:
        extra = "&fmt=fmp4"
        if part:
            extra += f"&part={part}"
    return (
        f"{path}"
        f"?url={urllib.parse.quote(cdn_url, safe='')}&{signed}{extra}"
    )


def _ensure_hls_version(m3u8_text: str, minimum: int = 7) -> str:
    lines = m3u8_text.splitlines()
    out = []
    saw_version = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#EXT-X-VERSION:"):
            saw_version = True
            try:
                ver = int(stripped.split(":", 1)[1].strip())
            except ValueError:
                ver = 0
            if ver < minimum:
                out.append(f"#EXT-X-VERSION:{minimum}")
            else:
                out.append(stripped)
        else:
            out.append(line if line.strip() else line)
    if not saw_version:
        # Insert after #EXTM3U
        inserted = False
        rebuilt = []
        for line in out:
            rebuilt.append(line)
            if not inserted and line.strip() == "#EXTM3U":
                rebuilt.append(f"#EXT-X-VERSION:{minimum}")
                inserted = True
        if not inserted:
            rebuilt.insert(0, f"#EXT-X-VERSION:{minimum}")
            rebuilt.insert(0, "#EXTM3U")
        return "\n".join(rebuilt)
    return "\n".join(out)


def _segment_fingerprint(m3u8_text: str) -> str | None:
    """Stable id for a quality rung's underlying encode (etag / path hash)."""
    url = _first_media_url(m3u8_text)
    if not url:
        return None
    try:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        for key in ("etag", "pmk", "fid", "xcode"):
            vals = qs.get(key)
            if vals and vals[0]:
                return f"{key}:{vals[0][:96]}"
        leaf = parsed.path.rsplit("/", 1)[-1]
        return f"path:{leaf[:96]}" if leaf else None
    except Exception:
        return None


def _first_media_url(m3u8_text: str) -> str | None:
    for line in m3u8_text.splitlines():
        s = line.strip()
        if s.startswith("http://") or s.startswith("https://"):
            return s
    return None


def _playlist_duration_seconds(m3u8_text: str) -> float:
    total = 0.0
    for m in re.findall(r"#EXTINF:([\d.]+)", m3u8_text or ""):
        try:
            total += float(m)
        except ValueError:
            continue
    return total


def _mp4_dimensions(data: bytes) -> tuple[int, int] | None:
    """Read width/height from the first ``tkhd`` box (16.16 fixed-point)."""
    n = len(data or b"")
    i = 0
    while i + 8 <= n:
        size = int.from_bytes(data[i : i + 4], "big")
        typ = data[i + 4 : i + 8]
        if size == 1 and i + 16 <= n:
            size = int.from_bytes(data[i + 8 : i + 16], "big")
            hdr = 16
        else:
            hdr = 8
        if size < hdr:
            break
        if typ == b"tkhd":
            body = data[i + hdr : i + size]
            if len(body) < 84:
                return None
            ver = body[0]
            if ver == 1:
                if len(body) < 96:
                    return None
                w_raw = int.from_bytes(body[88:92], "big")
                h_raw = int.from_bytes(body[92:96], "big")
            else:
                w_raw = int.from_bytes(body[76:80], "big")
                h_raw = int.from_bytes(body[80:84], "big")
            w, h = w_raw >> 16, h_raw >> 16
            if 16 <= w <= 7680 and 16 <= h <= 4320:
                return w, h
            return None
        if typ in (b"moov", b"trak", b"mdia", b"minf", b"stbl"):
            i += hdr
            continue
        if size == 0:
            break
        i += size
    return None


def _cdn_url_ts_size(cdn_url: str | None) -> int | None:
    if not cdn_url:
        return None
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(cdn_url).query)
        raw = (qs.get("ts_size") or [None])[0]
        return int(raw) if raw else None
    except Exception:
        return None


async def _probe_cdn_dimensions(cdn_url: str | None) -> dict | None:
    """Range-fetch the start of a progressive clip and parse real WxH."""
    if not cdn_url:
        return None
    from downloader import COOKIES_DICT

    client = _get_active_client()
    try:
        r = await client.get(
            cdn_url,
            headers={
                "User-Agent": UA,
                "Referer": "https://dm.1024terabox.com/",
                "Range": "bytes=0-262143",
            },
            cookies=COOKIES_DICT,
            timeout=httpx.Timeout(8.0, connect=3.0),
        )
        data = r.content or b""
    except Exception as exc:
        logger.warning("[Manifest] Dimension probe failed: %s", exc)
        return None

    wh = _mp4_dimensions(data)
    if not wh:
        return None
    width, height = wh
    out: dict = {"width": width, "height": height}
    ts_size = _cdn_url_ts_size(cdn_url)
    if ts_size and ts_size > 0:
        out["ts_size"] = ts_size
    return out


def _bytes_look_like_fmp4(data: bytes) -> bool:
    if len(data) < 8:
        return False
    if data[0] == 0x47:  # MPEG-TS sync
        return False
    if data[4:8] == b"ftyp" or data[0:4] == b"ftyp":
        return True
    # Partial box scan for moof/moov in the first probe window
    return b"moof" in data or b"moov" in data or b"ftyp" in data


async def _probe_is_fmp4(cdn_url: str) -> bool:
    from downloader import COOKIES_DICT

    client = _get_active_client()
    try:
        r = await client.get(
            cdn_url,
            headers={
                "User-Agent": UA,
                "Referer": "https://dm.1024terabox.com/",
                "Range": "bytes=0-63",
            },
            cookies=COOKIES_DICT,
            timeout=httpx.Timeout(8.0, connect=3.0),
        )
        return _bytes_look_like_fmp4(r.content[:64])
    except Exception as exc:
        logger.warning("[Stream] fMP4 probe failed: %s", exc)
        return False


def _ensure_independent_segments(m3u8_text: str) -> str:
    lines = m3u8_text.splitlines()
    if any(line.strip().startswith("#EXT-X-INDEPENDENT-SEGMENTS") for line in lines):
        return m3u8_text
    out: list[str] = []
    placed = False
    for line in lines:
        out.append(line)
        if not placed and line.strip() == "#EXTM3U":
            out.append("#EXT-X-INDEPENDENT-SEGMENTS")
            placed = True
    if not placed:
        out.insert(0, "#EXT-X-INDEPENDENT-SEGMENTS")
        out.insert(0, "#EXTM3U")
    return "\n".join(out)


async def _normalize_fmp4_playlist(m3u8_text: str) -> str:
    """Make TeraBox fMP4 ladders playable under HLS.js without progressive fallback.

    Upstream often already has a real ``#EXT-X-MAP`` (CMAF init) — keep it and
    only bump the version so URI rewriting stays valid.

    When segments are *independent* fMP4 chunks (each starts with ``ftyp``) and
    there is no MAP, do **not** fake a MAP from the first media URL — that
    duplicates init+media and triggers ``fragParsingError``. Mark
    ``#EXT-X-INDEPENDENT-SEGMENTS`` instead and let HLS.js MP4 passthrough work.
    """
    from api.config import FMP4_NORMALIZE

    if not FMP4_NORMALIZE or not m3u8_text:
        return m3u8_text

    lines = m3u8_text.splitlines()
    map_uris = []
    for line in lines:
        s = line.strip()
        if s.startswith("#EXT-X-MAP:") and 'URI="' in s:
            map_uris.append(s.split('URI="', 1)[1].split('"', 1)[0])

    first_url = _first_media_url(m3u8_text)

    # Heal older bad injects: MAP URI == first media URL means the media segment
    # was wrongly reused as CMAF init → strip MAP, mark independent instead.
    if map_uris and first_url and any(u == first_url for u in map_uris):
        logger.info("[Stream] Stripping self-referential EXT-X-MAP (independent fMP4)")
        cleaned = [
            ln for ln in lines
            if not ln.strip().startswith("#EXT-X-MAP:")
        ]
        return _ensure_hls_version(
            _ensure_independent_segments("\n".join(cleaned)),
            7,
        )

    if map_uris:
        return _ensure_hls_version(m3u8_text, 7)

    if not first_url:
        return m3u8_text

    if not await _probe_is_fmp4(first_url):
        return m3u8_text

    logger.info(
        "[Stream] fMP4 without MAP — tagging INDEPENDENT-SEGMENTS (init=%s…)",
        first_url[:64],
    )
    return _ensure_hls_version(_ensure_independent_segments(m3u8_text), 7)


def _build_master_playlist(request: Request, surl: str, ready_qualities: dict, link: str = "") -> Response:
    playlist = ["#EXTM3U", "#EXT-X-VERSION:3"]
    # Low → high so HLS startLevel 0 / first variant is the cheapest cold start.
    # RESOLUTION/NAME come from probed pixels when available — never invent a
    # taller rung than the encode. Duplicate etags / identical heights collapse.
    quality_meta = [
        ("360p",  600000,  640, 360),
        ("480p",  1200000, 854, 480),
        ("720p",  2500000, 1280, 720),
        ("1080p", 4000000, 1920, 1080),
    ]
    encoded_link = urllib.parse.quote(link) if link else ""
    link_param = f"&url={encoded_link}" if encoded_link else ""
    fmt_param = "&fmt=fmp4" if _wants_browser_fmp4(request) else ""

    # Walk low→high. Drop a rung when its encode fingerprint or measured
    # pixel height already appeared (keep the first = cheaper cold-start for
    # identical twins; for same height with different etags keep the one with
    # larger ts_size by replacing).
    keep_ordered: list[str] = []
    seen_fp: set[str] = set()
    height_index: dict[int, int] = {}  # height -> index in keep_ordered

    for qname, _bw, _dw, _dh in quality_meta:
        meta = ready_qualities.get(qname)
        if not meta:
            continue
        fp = meta.get("fingerprint") or ""
        if fp and fp in seen_fp:
            logger.info(
                "[Manifest] Duplicate encode drop %s (fingerprint=%s)",
                qname,
                fp[:48],
            )
            continue
        h = int(meta.get("height") or 0)
        if h > 0 and h in height_index:
            prev_i = height_index[h]
            prev_name = keep_ordered[prev_i]
            prev_meta = ready_qualities.get(prev_name) or {}
            prev_ts = int(prev_meta.get("ts_size") or 0)
            cur_ts = int(meta.get("ts_size") or 0)
            if cur_ts > prev_ts:
                logger.info(
                    "[Manifest] Same height %sp: replace %s with %s",
                    h,
                    prev_name,
                    qname,
                )
                keep_ordered[prev_i] = qname
                if fp:
                    seen_fp.add(fp)
            else:
                logger.info(
                    "[Manifest] Same height %sp: drop %s keep %s",
                    h,
                    qname,
                    prev_name,
                )
            continue
        if fp:
            seen_fp.add(fp)
        if h > 0:
            height_index[h] = len(keep_ordered)
        keep_ordered.append(qname)

    keep_names = set(keep_ordered)

    for qname, fallback_bw, fallback_w, fallback_h in quality_meta:
        if qname not in keep_names:
            continue
        meta = ready_qualities[qname]
        q_fs_id = meta["fs_id"]
        width = int(meta.get("width") or fallback_w)
        height = int(meta.get("height") or fallback_h)
        if width <= 0 or height <= 0:
            width, height = fallback_w, fallback_h
        # Honest label = measured pixels (or Terabox rung name as last resort).
        display_name = f"{height}p" if height > 0 else qname
        ts_size = int(meta.get("ts_size") or 0)
        duration = float(meta.get("duration") or 0.0)
        if ts_size > 0 and duration > 1.0:
            bandwidth = max(100_000, int(ts_size * 8 / duration))
        elif ts_size > 0:
            bandwidth = max(100_000, int(ts_size * 8 / 60))
        else:
            bandwidth = fallback_bw
        signed = make_signed_params(request, surl, q_fs_id, "manifest", kind="manifest")
        # Root-relative keeps the playlist compact; HLS resolves against API host.
        # quality= keeps the upstream Terabox rung key (360p/480p/…) even when
        # NAME/RESOLUTION are the measured pixels.
        stream_url = (
            f"/api/stream/playlist.m3u8"
            f"?surl={surl}&fs_id={q_fs_id}&quality={qname}{link_param}&{signed}{fmt_param}"
        )
        playlist.append(
            f'#EXT-X-STREAM-INF:BANDWIDTH={bandwidth},RESOLUTION={width}x{height},NAME="{display_name}"'
        )
        playlist.append(stream_url)
    return Response(
        content="\n".join(playlist),
        media_type="application/x-mpegURL",
        headers=_playlist_response_headers(max_age=45),
    )


def _rewrite_external_fallback_m3u8(request: Request, m3u8_text: str) -> Response:
    """Unwrap slow third-party *.workers.dev segment wrappers and proxy direct TeraBox CDN
    segments through our own fast /api/stream/segment.ts endpoint."""
    from api.middleware import _is_allowed_stream_host

    rewritten: list[str] = []
    for raw_line in m3u8_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("http://") or line.startswith("https://"):
            target = line
            parsed = urllib.parse.urlsplit(line)
            if parsed.netloc.lower().endswith(".workers.dev"):
                qs = urllib.parse.parse_qs(parsed.query)
                unwrapped = (qs.get("url") or [""])[0]
                if unwrapped.startswith("http://") or unwrapped.startswith("https://"):
                    target = unwrapped
            target_host = urllib.parse.urlsplit(target).hostname or ""
            if target_host and _is_allowed_stream_host(target_host):
                rewritten.append(_proxy_segment_url(request, target))
            else:
                rewritten.append(line)
        else:
            rewritten.append(line)

    return Response(
        content="\n".join(rewritten) + "\n",
        media_type="application/vnd.apple.mpegurl",
        headers={
            "Cache-Control": "no-cache",
            "Access-Control-Allow-Origin": "*",
        },
    )


def _rewrite_m3u8(request: Request, m3u8_text: str) -> Response:
    """Proxy CDN URLs for players.

    Default (APK / ExoPlayer): keep standalone MP4 clips and inject
    ``#EXT-X-DISCONTINUITY`` before each ``#EXTINF``.

    Browser mode (``fmt=fmp4``): remux each clip to CMAF fMP4 and emit a
    per-segment ``#EXT-X-MAP`` so hls.js can demux via MSE.
    """
    browser_fmp4 = _wants_browser_fmp4(request)
    if browser_fmp4:
        # Remux first clips into URL cache while the player parses the playlist.
        _schedule_fmp4_prefetch(m3u8_text)
    rewritten = []
    has_discontinuity = False
    saw_map = False
    pending_extinf: str | None = None

    for line in m3u8_text.splitlines():
        line = line.strip()
        if not line:
            continue

        # Drop INDEPENDENT-SEGMENTS — fights per-segment DISCONTINUITY (APK) and
        # the browser fMP4 MAP+DISCONTINUITY model (hls.js freezes picture).
        if line.startswith("#EXT-X-INDEPENDENT-SEGMENTS"):
            continue
        if line.startswith("#EXT-X-VERSION:"):
            try:
                ver = int(line.split(":", 1)[1].strip())
            except ValueError:
                ver = 0
            if browser_fmp4:
                rewritten.append(f"#EXT-X-VERSION:{max(ver, 7)}")
                continue
            # Keep real upstream versions; strip our forced v7-only injects later
            # if MAP is absent (standalone MP4 path does not need HLS v7).
            if ver >= 7 and "#EXT-X-MAP:" not in m3u8_text:
                continue
            rewritten.append(line)
            continue

        # Proxy URI="https://…" inside #EXT-X-MAP / KEY / etc.
        if line.startswith("#") and "URI=" in line.upper():
            def _rewrite_uri(match: re.Match) -> str:
                uri = match.group(2)
                if uri.startswith("http://") or uri.startswith("https://"):
                    part = "init" if browser_fmp4 else None
                    return f"{match.group(1)}{_proxy_segment_url(request, uri, part=part)}{match.group(3)}"
                return match.group(0)

            line = _URI_ATTR_RE.sub(_rewrite_uri, line)
            if line.startswith("#EXT-X-MAP:"):
                saw_map = True
            rewritten.append(line)
            continue

        if line.startswith("#EXT-X-DISCONTINUITY"):
            has_discontinuity = True
            rewritten.append(line)
        elif line.startswith("#EXTINF:"):
            if browser_fmp4:
                # Hold EXTINF until we see the media URL so MAP can precede it.
                pending_extinf = line
            else:
                if not has_discontinuity:
                    rewritten.append("#EXT-X-DISCONTINUITY")
                has_discontinuity = False
                rewritten.append(line)
        elif line.startswith("http://") or line.startswith("https://"):
            if browser_fmp4:
                if not has_discontinuity:
                    rewritten.append("#EXT-X-DISCONTINUITY")
                has_discontinuity = False
                # Per-segment init — each hybcloud clip has its own moov.
                rewritten.append(
                    f'#EXT-X-MAP:URI="{_proxy_segment_url(request, line, part="init")}"'
                )
                saw_map = True
                if pending_extinf:
                    rewritten.append(pending_extinf)
                    pending_extinf = None
                rewritten.append(_proxy_segment_url(request, line, part="media"))
            else:
                has_discontinuity = False
                rewritten.append(_proxy_segment_url(request, line))
        else:
            if pending_extinf and not line.startswith("#"):
                # Flush unexpected content after a held EXTINF.
                if not has_discontinuity:
                    rewritten.append("#EXT-X-DISCONTINUITY")
                rewritten.append(pending_extinf)
                pending_extinf = None
                has_discontinuity = False
            rewritten.append(line)

    body = "\n".join(rewritten)
    if browser_fmp4:
        body = _ensure_hls_version(body, 7)
        # Do NOT inject EXT-X-INDEPENDENT-SEGMENTS here. Each hybcloud clip is a
        # discontinuity + its own MAP; INDEPENDENT-SEGMENTS fights that model and
        # is a common cause of "scrubber runs, picture frozen" in hls.js/MSE.
        body = "\n".join(
            ln for ln in body.splitlines()
            if not ln.startswith("#EXT-X-INDEPENDENT-SEGMENTS")
        )
    elif saw_map:
        body = _ensure_hls_version(body, 7)

    return Response(
        content=body,
        media_type="application/x-mpegURL",
        headers=_playlist_response_headers(max_age=45),
    )


async def _fetch_raw_quality_m3u8(matching_file: dict, quality: str, qtype: str) -> str | None:
    """Fetch upstream media playlist text for a quality (no rewrite)."""
    import downloader as dl

    filename = matching_file.get("filename", "")
    my_file_path = dl.ROOT_PATH.rstrip("/") + "/" + filename
    encoded_path = urllib.parse.quote(my_file_path)
    url = (
        f"{dl.BASE_API}/api/streaming?{dl.qp()}&path={encoded_path}&type={qtype}"
        f"&bdstoken={dl.BDSTOKEN}&isplayer=1&check_blue=1&clienttype=1&resolution={quality}"
    )
    try:
        sr = await _proxy_get_with_failover(url, capped=True)
    except Exception as exc:
        logger.warning("[Stream] Quality playlist fetch failed (%s): %s", quality, exc)
        return None
    if sr.status_code != 200 or "#EXTM3U" not in sr.text:
        logger.warning(
            "[Stream] Quality playlist bad response (%s status=%s)",
            quality,
            getattr(sr, "status_code", "?"),
        )
        return None
    return sr.text


async def _warm_first_segment(cdn_url: str) -> None:
    """Touch the first CDN segment so cookies/TCP are hot before the player asks."""
    from downloader import COOKIES_DICT

    client = _get_active_client()
    try:
        await client.get(
            cdn_url,
            headers={
                "User-Agent": UA,
                "Referer": "https://dm.1024terabox.com/",
                "Range": "bytes=0-65535",
            },
            cookies=COOKIES_DICT,
            timeout=httpx.Timeout(12.0, connect=4.0),
        )
    except Exception as exc:
        logger.debug("[Stream] First-segment warm skipped: %s", exc)


async def warm_media_playlists(
    matching_file: dict,
    surl: str,
    ready_qualities: dict | None = None,
) -> None:
    """Cache 360p/480p media playlists and warm the first segment (background)."""
    fs_id = str(matching_file.get("original_fs_id") or matching_file.get("fs_id") or "")
    if not fs_id:
        return
    targets = []
    for q in ("360p", "480p"):
        if ready_qualities is not None and q not in ready_qualities:
            continue
        qtype = QUALITIES_MAP.get(q)
        if qtype:
            targets.append((q, qtype))
    for quality, qtype in targets:
        cached = _get_manifest_cache(surl, fs_id, quality)
        if isinstance(cached, str) and cached.startswith("#EXTM3U"):
            m3u8_text = cached
        else:
            m3u8_text = await _fetch_raw_quality_m3u8(matching_file, quality, qtype)
            if not m3u8_text:
                continue
            m3u8_text = await _normalize_fmp4_playlist(m3u8_text)
            _put_manifest_cache(surl, fs_id, quality, m3u8_text, MANIFEST_CACHE_TTL_SECONDS)
            logger.info("[PreWarm] Cached %s media playlist (surl=%s)", quality, surl)

        if quality == "360p" or (quality == "480p" and "360p" not in (ready_qualities or {})):
            first = _first_media_url(m3u8_text)
            if first:
                await _warm_first_segment(first)
            break  # one first-segment warm is enough


async def _fetch_quality_playlist(
    request: Request,
    matching_file: dict,
    quality: str,
    qtype: str,
    surl: str = "",
) -> Response:
    m3u8_text = await _fetch_raw_quality_m3u8(matching_file, quality, qtype)
    if not m3u8_text:
        return JSONResponse(
            {"status": "error", "message": "Failed to retrieve stream after proxy failover."},
            status_code=502,
        )

    m3u8_text = await _normalize_fmp4_playlist(m3u8_text)
    fs_id = str(matching_file.get("original_fs_id") or matching_file.get("fs_id") or "")
    _put_manifest_cache(surl, fs_id, quality, m3u8_text, MANIFEST_CACHE_TTL_SECONDS)
    return _rewrite_m3u8(request, m3u8_text)
