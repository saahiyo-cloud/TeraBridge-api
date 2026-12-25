"""Remux standalone (progressive) MP4 / MPEG-TS clips into CMAF-style fMP4 parts.

Terabox hybcloud HLS segments are usually complete unfragmented MP4s
(ftyp/moov/mdat). Browsers using hls.js need fragmented MP4 (moof/mdat) plus an
init segment (ftyp/moov+mvex). The Android APK demuxes the progressive form
natively; this module is only used when a browser requests ``fmt=fmp4``.

URL-keyed cache: init + media for the same CDN clip share one fetch+remux.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

logger = logging.getLogger("terabridge.fmp4_remux")

FFMPEG_BIN = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg") or "ffmpeg"
REMUX_CACHE_TTL = int(os.environ.get("FMP4_REMUX_CACHE_TTL", "300"))
REMUX_CACHE_MAX = int(os.environ.get("FMP4_REMUX_CACHE_MAX", "64"))
REMUX_TIMEOUT_SEC = float(os.environ.get("FMP4_REMUX_TIMEOUT", "25"))
# Shared across Gunicorn workers in the same container (in-memory is per-process).
REMUX_DISK_DIR = os.environ.get("FMP4_REMUX_DISK_CACHE", "/tmp/tb-fmp4-cache")

# URL → (expires_at, parts). Keyed by CDN URL so init+media share one remux.
_url_cache: dict[str, tuple[float, "Fmp4Parts"]] = {}
_url_locks: dict[str, asyncio.Lock] = {}
_locks_guard = asyncio.Lock()


@dataclass(frozen=True)
class Fmp4Parts:
    init: bytes
    media: bytes


def ffmpeg_available() -> bool:
    path = shutil.which(FFMPEG_BIN) if os.path.basename(FFMPEG_BIN) == FFMPEG_BIN else (
        FFMPEG_BIN if os.path.isfile(FFMPEG_BIN) else None
    )
    return bool(path)


def url_cache_key(cdn_url: str) -> str:
    return hashlib.sha256(cdn_url.encode("utf-8", "replace")).hexdigest()


def _disk_paths(key: str) -> tuple[str, str, str]:
    folder = os.path.join(REMUX_DISK_DIR, key[:2], key)
    return folder + ".init", folder + ".media", folder + ".exp"


def _disk_get(cdn_url: str) -> Fmp4Parts | None:
    key = url_cache_key(cdn_url)
    init_p, media_p, exp_p = _disk_paths(key)
    try:
        if not (os.path.isfile(init_p) and os.path.isfile(media_p) and os.path.isfile(exp_p)):
            return None
        expires = float(open(exp_p, encoding="utf-8").read().strip())
        if time.time() >= expires:
            for p in (init_p, media_p, exp_p):
                try:
                    os.remove(p)
                except OSError:
                    pass
            return None
        with open(init_p, "rb") as f:
            init = f.read()
        with open(media_p, "rb") as f:
            media = f.read()
        if not init or not media:
            return None
        return Fmp4Parts(init=init, media=media)
    except Exception:
        return None


def _disk_put(cdn_url: str, parts: Fmp4Parts) -> None:
    key = url_cache_key(cdn_url)
    init_p, media_p, exp_p = _disk_paths(key)
    try:
        os.makedirs(os.path.dirname(init_p), exist_ok=True)
        tmp_i, tmp_m, tmp_e = init_p + ".tmp", media_p + ".tmp", exp_p + ".tmp"
        with open(tmp_i, "wb") as f:
            f.write(parts.init)
        with open(tmp_m, "wb") as f:
            f.write(parts.media)
        with open(tmp_e, "w", encoding="utf-8") as f:
            f.write(str(time.time() + REMUX_CACHE_TTL))
        os.replace(tmp_i, init_p)
        os.replace(tmp_m, media_p)
        os.replace(tmp_e, exp_p)
    except Exception as exc:
        logger.debug("[fMP4] disk cache write skipped: %s", exc)


def get_cached_parts(cdn_url: str) -> Fmp4Parts | None:
    key = url_cache_key(cdn_url)
    item = _url_cache.get(key)
    if item:
        expires, parts = item
        if time.time() < expires:
            return parts
        _url_cache.pop(key, None)
    parts = _disk_get(cdn_url)
    if parts:
        # Promote to this worker's memory cache.
        _url_cache[key] = (time.time() + REMUX_CACHE_TTL, parts)
        return parts
    return None


def _cache_put(cdn_url: str, parts: Fmp4Parts) -> None:
    key = url_cache_key(cdn_url)
    if len(_url_cache) >= REMUX_CACHE_MAX:
        ordered = sorted(_url_cache.items(), key=lambda kv: kv[1][0])
        for old_key, _ in ordered[: max(1, REMUX_CACHE_MAX // 4)]:
            _url_cache.pop(old_key, None)
    _url_cache[key] = (time.time() + REMUX_CACHE_TTL, parts)
    _disk_put(cdn_url, parts)


async def _lock_for(cdn_url: str) -> asyncio.Lock:
    key = url_cache_key(cdn_url)
    async with _locks_guard:
        lock = _url_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            _url_locks[key] = lock
        return lock


def _find_first_box(data: bytes, fourcc: bytes) -> int:
    i = 0
    n = len(data)
    while i + 8 <= n:
        size = int.from_bytes(data[i : i + 4], "big")
        typ = data[i + 4 : i + 8]
        header = 8
        if size == 1:
            if i + 16 > n:
                break
            size = int.from_bytes(data[i + 8 : i + 16], "big")
            header = 16
        if size < header:
            break
        if typ == fourcc:
            return i
        i += size
    return -1


def looks_like_mp4(data: bytes) -> bool:
    if len(data) < 8:
        return False
    return data[4:8] == b"ftyp" or data[0:4] == b"ftyp"


def looks_like_mpegts(data: bytes) -> bool:
    """MPEG-TS packets start with 0x47 and are typically 188 bytes."""
    if len(data) < 188:
        return False
    if data[0] != 0x47:
        return False
    # Confirm a few sync bytes at packet boundaries.
    hits = 0
    for off in (0, 188, 376, 564):
        if off < len(data) and data[off] == 0x47:
            hits += 1
    return hits >= 2


def split_fragmented_mp4(data: bytes) -> Fmp4Parts:
    """Split ftyp(+moov…) / moof+mdat from a fragmented MP4 byte stream."""
    moof = _find_first_box(data, b"moof")
    if moof <= 0:
        raise ValueError("remux output missing moof box")
    init = data[:moof]
    media = data[moof:]
    # ffmpeg often appends ``mfra`` after the last mdat. MSE SourceBuffers only
    # want moof/mdat pairs — trailing mfra can stall video while audio/clock runs.
    mfra = _find_first_box(media, b"mfra")
    if mfra >= 0:
        media = media[:mfra]
    if _find_first_box(init, b"moov") < 0:
        raise ValueError("remux init missing moov box")
    if _find_first_box(media, b"mdat") < 0:
        raise ValueError("remux media missing mdat box")
    return Fmp4Parts(init=init, media=media)


def _ffmpeg_to_fmp4(src_path: str, dst_path: str) -> None:
    cmd = [
        FFMPEG_BIN,
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-fflags",
        "+genpts",
        "-i",
        src_path,
        "-c",
        "copy",
        "-f",
        "mp4",
        "-movflags",
        "frag_keyframe+empty_moov+default_base_moof+omit_tfhd_offset+dash",
        "-avoid_negative_ts",
        "make_zero",
        dst_path,
    ]
    try:
        subprocess.run(
            cmd,
            check=True,
            capture_output=True,
            timeout=REMUX_TIMEOUT_SEC,
        )
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or b"").decode("utf-8", "replace")[:400]
        raise RuntimeError(f"ffmpeg remux failed: {err}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("ffmpeg remux timed out") from exc


def remux_progressive_mp4_sync(data: bytes) -> Fmp4Parts:
    """Run ffmpeg -c copy to produce init + media parts from progressive MP4."""
    if not data:
        raise ValueError("empty segment")
    if not looks_like_mp4(data):
        raise ValueError("segment is not an MP4")

    # Already fragmented (has moof) — just split.
    if _find_first_box(data, b"moof") >= 0:
        return split_fragmented_mp4(data)

    if not ffmpeg_available():
        raise RuntimeError("ffmpeg is not installed")

    with tempfile.TemporaryDirectory(prefix="tb-fmp4-") as td:
        src = os.path.join(td, "in.mp4")
        dst = os.path.join(td, "out.mp4")
        with open(src, "wb") as f:
            f.write(data)
        _ffmpeg_to_fmp4(src, dst)
        with open(dst, "rb") as f:
            out = f.read()
    return split_fragmented_mp4(out)


def remux_mpegts_sync(data: bytes) -> Fmp4Parts:
    """Remux MPEG-TS bytes into CMAF fMP4 init+media via ffmpeg."""
    if not data:
        raise ValueError("empty segment")
    if not looks_like_mpegts(data):
        raise ValueError("segment is not MPEG-TS")
    if not ffmpeg_available():
        raise RuntimeError("ffmpeg is not installed")

    with tempfile.TemporaryDirectory(prefix="tb-ts-") as td:
        src = os.path.join(td, "in.ts")
        dst = os.path.join(td, "out.mp4")
        with open(src, "wb") as f:
            f.write(data)
        _ffmpeg_to_fmp4(src, dst)
        with open(dst, "rb") as f:
            out = f.read()
    return split_fragmented_mp4(out)


def remux_any_sync(data: bytes) -> tuple[Fmp4Parts, str]:
    """Remux MP4 or MPEG-TS. Returns (parts, kind) where kind is mp4|ts|split."""
    if not data:
        raise ValueError("empty segment")
    if looks_like_mp4(data):
        if _find_first_box(data, b"moof") >= 0:
            return split_fragmented_mp4(data), "split"
        return remux_progressive_mp4_sync(data), "mp4"
    if looks_like_mpegts(data):
        return remux_mpegts_sync(data), "ts"
    raise ValueError("unsupported segment format (not MP4 or MPEG-TS)")


async def get_or_remux(
    cdn_url: str,
    fetcher: Callable[[], Awaitable[bytes]],
) -> tuple[Fmp4Parts, str]:
    """Return remuxed parts for ``cdn_url``, fetching at most once.

    ``source`` is ``cache`` | ``mp4`` | ``ts`` | ``split``.
    """
    hit = get_cached_parts(cdn_url)
    if hit:
        return hit, "cache"

    lock = await _lock_for(cdn_url)
    async with lock:
        hit = get_cached_parts(cdn_url)
        if hit:
            return hit, "cache"
        data = await fetcher()
        parts, kind = await asyncio.to_thread(remux_any_sync, data)
        _cache_put(cdn_url, parts)
        logger.info(
            "[fMP4] remuxed(%s) init=%dB media=%dB url=%s…",
            kind,
            len(parts.init),
            len(parts.media),
            cdn_url[:72],
        )
        return parts, kind


# Back-compat for older call sites that already hold the body.
async def remux_progressive_mp4(cdn_url: str, data: bytes) -> Fmp4Parts:
    async def _ready() -> bytes:
        return data

    parts, _ = await get_or_remux(cdn_url, _ready)
    return parts
