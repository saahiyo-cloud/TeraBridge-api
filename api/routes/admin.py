"""
api/routes/admin.py — Admin, observability, and cron routes.

Routes:
  GET  /api/stats            — cache, rate-limiter, session health (admin only)
  GET  /api/debug_curl       — raw HTTP probe for debugging (admin only)
  GET|POST /api/admin/config — read / update account pool credentials (admin only)
  GET|POST /api/cron/validate — validate session cookies, fire webhook alerts
"""
import asyncio
import hmac
import json
import logging
import os
import time
import urllib.parse

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from api.auth import check_admin, get_recent_auth_errors
from api.cache import cache
from api.config import CRON_SECRET, NOTIFICATION_WEBHOOK_URL
from api.middleware import _is_allowed_stream_host, _is_private_or_local_host, client_ip
from api.rate_limiter import rate_limiter
from api.redis_client import redis_client
from api.account_pool import (
    ACCOUNTS_HASH_KEY,
    ACTIVE_ACCOUNT_KEY,
    get_all_accounts,
    get_next_healthy_account,
    mark_account_unhealthy,
    safe_json_loads,
    extract_ndus,
    fetch_account_profile,
)
from downloader import (
    UA,
    COOKIE,
    BASE_API,
    qp,
    parse_cookies,
    validate_session_cookie,
    resolve_tokens_from_cookie,
)
from api.signing import make_signed_params

logger = logging.getLogger("terabridge.routes.admin")
router = APIRouter()

_start_time = time.time()  # set by index.py via set_start_time()


def set_start_time(t: float):
    global _start_time
    _start_time = t


# ─── Webhook helper (shared with resolve.py via import) ──────────────

import datetime


async def send_webhook_alert(message: str):
    if not NOTIFICATION_WEBHOOK_URL:
        return
    if "discord.com" in NOTIFICATION_WEBHOOK_URL:
        payload = {
            "embeds": [{
                "title": "🚨 TeraBridge API Warning",
                "description": message,
                "color": 16711680,
                "timestamp": datetime.datetime.utcnow().isoformat(),
            }]
        }
    elif "slack.com" in NOTIFICATION_WEBHOOK_URL:
        payload = {"text": f"🚨 *TeraBridge API Warning:*\n{message}"}
    else:
        payload = {"event": "session_expired", "message": message}
    try:
        async with httpx.AsyncClient() as c:
            await c.post(NOTIFICATION_WEBHOOK_URL, json=payload, timeout=10.0)
    except Exception as exc:
        logger.warning("Webhook send failed: %s", exc)


# ─── /api/stats ───────────────────────────────────────────────────────

@router.get("/api/stats")
async def stats(request: Request):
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

    if not await check_admin(request):
        await rate_limiter.record_auth_failure_async(ip)
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
            headers=rate_limiter.get_headers(ip),
        )

    uptime = int(time.time() - _start_time)
    redis_status = "connected" if redis_client else "disabled"

    session_health = {
        "status": "unknown",
        "last_checked_timestamp": None,
        "message": "No validation check run yet.",
    }
    if redis_client:
        try:
            status_data = redis_client.hgetall("terabridge:status")
            if status_data:
                # Fields written by /api/cron/validate: status, last_checked,
                # checked_count, invalidated_count.
                status_data = {
                    (k.decode("utf-8") if isinstance(k, bytes) else str(k)):
                    (v.decode("utf-8") if isinstance(v, bytes) else v)
                    for k, v in status_data.items()
                }

                def _int_or_none(v):
                    try:
                        return int(v)
                    except (TypeError, ValueError):
                        return None

                checked = _int_or_none(status_data.get("checked_count"))
                invalidated = _int_or_none(status_data.get("invalidated_count"))
                cron_status = status_data.get("status") or "unknown"
                if checked is not None and invalidated is not None:
                    message = f"Last cron check: {checked} account(s) checked, {invalidated} invalidated."
                else:
                    message = None
                session_health = {
                    "status": cron_status,
                    "last_checked_timestamp": _int_or_none(status_data.get("last_checked")),
                    "checked_count": checked,
                    "invalidated_count": invalidated,
                    "message": message,
                }
        except Exception:
            pass

    from api.config import FIREBASE_PROJECT_ID
    from api.metrics import get_analytics_summary
    analytics = get_analytics_summary()
    return {
        "status":              "online",
        "uptime_seconds":      uptime,
        "redis":               redis_status,
        "session_health":      session_health,
        "cache":               cache.stats(),
        "rate_limiter":        rate_limiter.stats(),
        "firebase_project_id": FIREBASE_PROJECT_ID,
        "recent_auth_errors":  get_recent_auth_errors(),
        "traffic":             analytics.get("traffic"),
    }


# ─── /api/admin/analytics ─────────────────────────────────────────────

@router.get("/api/admin/analytics")
async def admin_analytics(request: Request):
    if not await check_admin(request):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
        )
    from api.metrics import get_analytics_summary
    return get_analytics_summary()


@router.post("/api/admin/metrics/reset")
async def admin_reset_metrics(request: Request):
    if not await check_admin(request):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
        )
    from api.metrics import reset_metrics, record_event
    reset_metrics()
    record_event(
        "metrics_reset",
        "Telemetry and traffic counters reset to fresh baseline by admin",
        level="success",
    )
    return {"status": "success", "message": "Telemetry metrics reset successfully"}


# ─── /api/admin/proxies/test ──────────────────────────────────────────

@router.post("/api/admin/proxies/test")
async def test_all_proxies(request: Request):
    if not await check_admin(request):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
        )
    from api.proxy_manager import proxy_manager, mask_proxy
    from api.metrics import record_event

    results = []
    # Unmasked URLs stay server-side; responses only carry the masked form.
    proxies = proxy_manager.get_proxy_urls()

    async def _probe(raw_url):
        masked = mask_proxy(raw_url)
        t0 = time.time()
        try:
            async with httpx.AsyncClient(timeout=10.0, proxy=raw_url) as client:
                r = await client.get("https://dm.1024terabox.com/main", follow_redirects=True)
                lat = round((time.time() - t0) * 1000, 1)
                if r.status_code == 200:
                    proxy_manager.mark_success(raw_url, latency_ms=lat)
                    return {"url": masked, "status": "healthy", "latency_ms": lat, "http_status": 200}
                elif r.status_code in (402, 407):
                    proxy_manager.mark_failure(raw_url, reason=f"HTTP {r.status_code} proxy authentication failure")
                    return {"url": masked, "status": "cooldown", "latency_ms": lat, "http_status": r.status_code}
                else:
                    return {"url": masked, "status": "warning", "latency_ms": lat, "http_status": r.status_code}
        except Exception as exc:
            lat = round((time.time() - t0) * 1000, 1)
            err_msg = str(exc)
            proxy_manager.mark_failure(raw_url, reason=f"Probe timeout/error: {err_msg[:60]}")
            return {"url": masked, "status": "error", "latency_ms": lat, "error": err_msg[:80]}

    if proxies:
        results = await asyncio.gather(*[_probe(p) for p in proxies])

    record_event("proxy_probe", f"Probed {len(results)} proxies in fleet", level="info")
    return {
        "status": "success",
        "results": results,
        "proxy_pool": proxy_manager.get_summary(),
    }


# ─── Mask helpers ───────────────────────────────────────────────────

def mask_proxy_url(proxy_url: str | None) -> str | None:
    if not proxy_url:
        return None
    try:
        parsed = urllib.parse.urlsplit(proxy_url)
        if parsed.username:
            netloc = f"{parsed.username}:***@{parsed.hostname}"
            if parsed.port:
                netloc += f":{parsed.port}"
            return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        return proxy_url
    except Exception:
        return "set"


# ─── /api/debug_curl ─────────────────────────────────────────────────

@router.get("/api/debug_curl")
async def debug_curl(request: Request):
    if not await check_admin(request):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
        )

    url = request.query_params.get("url")
    if not url:
        return JSONResponse(
            {"status": "error", "message": "Missing required parameter 'url'."},
            status_code=400,
        )

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return JSONResponse(
            {"status": "error", "message": "Forbidden: Unsupported URL scheme."},
            status_code=403,
        )
    hostname = parsed.hostname or ""
    if _is_private_or_local_host(hostname):
        return JSONResponse(
            {"status": "error", "message": "Forbidden: Private or loopback destination."},
            status_code=403,
        )
    # Only send Terabox cookies to allowlisted hosts
    from downloader import COOKIES_DICT, get_outbound_proxy
    request_cookies = COOKIES_DICT if _is_allowed_stream_host(hostname) else None
    proxy = get_outbound_proxy()

    try:
        async with httpx.AsyncClient(timeout=15.0, proxy=proxy, http2=True if not proxy else False) as client:
            r = await client.get(url, headers={"User-Agent": UA}, cookies=request_cookies)
            try:
                body = r.json()
            except Exception:
                body = r.text[:2000]
        return {
            "status":      "success",
            "status_code": r.status_code,
            "headers":     dict(r.headers),
            "body":        body,
        }
    except Exception as exc:
        return JSONResponse({"status": "error", "message": str(exc)}, status_code=500)


# ─── /api/admin/config ────────────────────────────────────────────────

@router.api_route("/api/admin/config", methods=["GET", "POST", "DELETE"])
async def admin_config(request: Request):
    if not await check_admin(request):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Admin API key required."},
            status_code=401,
        )

    if request.method == "POST":
        return await _handle_config_post(request)
    elif request.method == "DELETE":
        if not redis_client:
            return JSONResponse(
                {"status": "error", "message": "Redis client not configured. Accounts cannot be updated dynamically."},
                status_code=400,
            )
        return await _handle_config_delete(request)

    # GET — return masked pool summary
    return await _handle_config_get()


# Id of the card synthesised from TERABOX_COOKIE when no pool account matches it.
ENV_ACCOUNT_ID = "default_env"


def _is_synthetic_env_account(account_id: str | None) -> bool:
    """True when ``account_id`` is the synthesised .env card, not a stored pool account."""
    if account_id != ENV_ACCOUNT_ID:
        return False
    try:
        return not redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
    except Exception:
        return True


async def _handle_config_post(request: Request):
    from api.account_manager import load_config_from_redis

    try:
        data = await request.json()
    except Exception:
        data = {}

    # Handle proxy pool operations
    if "outbound_proxies" in data:
        from api.proxy_manager import proxy_manager
        from downloader import set_outbound_proxy
        count = proxy_manager.set_proxies(data.get("outbound_proxies"))
        next_p = proxy_manager.get_next_proxy()
        set_outbound_proxy(next_p.url if next_p else None)
        if not data.get("account_id") and not data.get("cookie") and not data.get("ndus") and not data.get("action"):
            return {
                "status": "success",
                "message": f"Proxy pool updated with {count} active proxies.",
                "proxy_pool": proxy_manager.get_summary(),
                "outbound_proxy": mask_proxy_url(next_p.url if next_p else None),
            }

    if "add_proxies" in data:
        from api.proxy_manager import proxy_manager
        from downloader import set_outbound_proxy
        added = proxy_manager.add_proxies(data.get("add_proxies"))
        next_p = proxy_manager.get_next_proxy()
        set_outbound_proxy(next_p.url if next_p else None)
        return {
            "status": "success",
            "message": f"Added {added} proxies to pool (total: {proxy_manager.get_total_count()}).",
            "proxy_pool": proxy_manager.get_summary(),
            "outbound_proxy": mask_proxy_url(next_p.url if next_p else None),
        }

    if data.get("action") == "clear_proxies" or data.get("clear_proxies"):
        from api.proxy_manager import proxy_manager
        from downloader import set_outbound_proxy
        proxy_manager.clear_proxies()
        set_outbound_proxy(None)
        return {
            "status": "success",
            "message": "Proxy pool cleared (direct mode active).",
            "proxy_pool": proxy_manager.get_summary(),
            "outbound_proxy": None,
        }

    # Handle dynamic single outbound proxy setting update (backwards compatibility)
    if "outbound_proxy" in data:
        proxy_val = (data.get("outbound_proxy") or "").strip()
        from downloader import set_outbound_proxy, get_outbound_proxy
        from api.proxy_manager import proxy_manager
        if proxy_val:
            proxy_manager.set_proxies([proxy_val])
            set_outbound_proxy(proxy_val)
        else:
            proxy_manager.clear_proxies()
            set_outbound_proxy(None)

        if not data.get("account_id") and not data.get("cookie") and not data.get("ndus") and not data.get("action"):
            return {
                "status": "success",
                "message": f"Outbound proxy {'updated' if proxy_val else 'cleared'}.",
                "outbound_proxy": mask_proxy_url(get_outbound_proxy()),
                "proxy_pool": proxy_manager.get_summary(),
            }

    if not redis_client:
        return JSONResponse(
            {
                "status": "error",
                "message": "Redis client not configured. Accounts cannot be updated dynamically.",
            },
            status_code=400,
        )

    from api.routes.resolve import get_active_account_id
    account_id = data.get("account_id") or get_active_account_id() or "account_1"

    if data.get("action") in ("activate", "verify") and _is_synthetic_env_account(account_id):
        return JSONResponse(
            {
                "status": "error",
                "message": (
                    "The .env account is not stored in the Redis pool, so it cannot be "
                    "activated or re-tested here. It is used automatically when no pool "
                    "account is healthy. Add it as a pool account to manage it."
                ),
            },
            status_code=400,
        )

    # Option to simply activate an existing account
    if data.get("action") == "activate":
        existing_raw = redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
        if not existing_raw:
            return JSONResponse({"status": "error", "message": f"Account '{account_id}' not found."}, status_code=404)
        acc_data = safe_json_loads(existing_raw)
        # Same rule as load_config_from_redis, which rotates away from any
        # account whose status is not exactly "healthy".
        if acc_data.get("status") != "healthy":
            return JSONResponse(
                {
                    "status": "error",
                    "message": f"Account '{account_id}' is marked {acc_data.get('status') or 'without a status'}; re-test it before activating.",
                },
                status_code=409,
            )
        redis_client.set(ACTIVE_ACCOUNT_KEY, account_id)
        load_config_from_redis()
        actual_id = get_active_account_id()
        if actual_id != account_id:
            return JSONResponse(
                {
                    "status": "error",
                    "message": f"Account '{account_id}' could not be activated; active account is '{actual_id}'.",
                    "active_account_id": actual_id,
                },
                status_code=409,
            )
        return {
            "status": "success",
            "message": f"Account '{account_id}' set as active account.",
            "active_account_id": account_id,
        }

    # Option to re-test/verify an account's health live
    if data.get("action") == "verify":
        existing_raw = redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
        if not existing_raw:
            return JSONResponse({"status": "error", "message": f"Account '{account_id}' not found."}, status_code=404)
        acc_data = safe_json_loads(existing_raw)
        cookie = acc_data.get("cookie")
        if not cookie:
            return JSONResponse({"status": "error", "message": "No cookie configured for this account."}, status_code=400)

        if "PANWEB=" not in cookie:
            cookie = f"{cookie}; PANWEB=1"
            acc_data["cookie"] = cookie

        try:
            tokens = await resolve_tokens_from_cookie(cookie)
            bds = tokens.get("bds_token") or acc_data.get("bds_token")
            js = tokens.get("js_token") or acc_data.get("js_token")
            acc_data["bds_token"] = bds
            acc_data["js_token"] = js

            prof = await fetch_account_profile(cookie, bds)
            if prof:
                acc_data.update(prof)

            acc_data["status"] = "healthy"
            acc_data["last_used"] = int(time.time())
            acc_data.pop("unhealthy_reason", None)
            acc_data.pop("unhealthy_at", None)

            redis_client.hset(ACCOUNTS_HASH_KEY, account_id, json.dumps(acc_data))
            return {
                "status": "success",
                "message": f"Account '{account_id}' verified healthy and active!",
                "account": acc_data,
            }
        except Exception as exc:
            acc_data["status"] = "unhealthy"
            acc_data["unhealthy_reason"] = f"Re-test failed: {exc}"
            acc_data["unhealthy_at"] = int(time.time())
            redis_client.hset(ACCOUNTS_HASH_KEY, account_id, json.dumps(acc_data))
            return JSONResponse({
                "status": "error",
                "message": f"Account re-test failed: {exc}"
            }, status_code=400)

    # Allow shorthand: just ndus token
    ndus_value = data.get("ndus")
    if ndus_value and not data.get("cookie"):
        data["cookie"] = f"ndus={ndus_value}; PANWEB=1"

    cookie_value = data.get("cookie")
    valid_keys = {"cookie", "js_token", "bds_token", "logid"}

    if cookie_value:
        try:
            resolved_tokens = await resolve_tokens_from_cookie(cookie_value)
            for key in ("bds_token", "js_token", "logid"):
                if resolved_tokens.get(key) and not data.get(key):
                    data[key] = resolved_tokens[key]
        except Exception as exc:
            return JSONResponse(
                {"status": "error", "message": f"Cookie validation failed: {exc}"},
                status_code=400,
            )
    else:
        updates = {k: v for k, v in data.items() if k in valid_keys and v is not None}
        if not updates:
            return JSONResponse(
                {
                    "status": "error",
                    "message": "No valid config updates. Provide at least 'ndus' or 'cookie'.",
                },
                status_code=400,
            )

    updates = {k: v for k, v in data.items() if k in valid_keys and v is not None}

    try:
        existing_raw = redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
        account_data: dict = safe_json_loads(existing_raw)

        account_data.update(updates)
        account_data["status"] = "healthy"
        account_data.setdefault("last_used", int(time.time()))
        account_data.pop("unhealthy_reason", None)
        account_data.pop("unhealthy_at", None)
        # Remove stale legacy fields
        for legacy in ("sign", "timestamp"):
            account_data.pop(legacy, None)

        # Validate schema before persisting
        if not account_data.get("cookie"):
            return JSONResponse(
                {"status": "error", "message": "Invalid account data: missing valid cookie."},
                status_code=400,
            )

        # Automatically fetch and attach account profile
        try:
            profile = await fetch_account_profile(account_data.get("cookie"), account_data.get("bds_token"))
            if profile:
                account_data.update(profile)
        except Exception:
            pass

        try:
            payload_json = json.dumps(account_data)
        except (TypeError, ValueError) as ser_err:
            return JSONResponse(
                {"status": "error", "message": f"Malformed account payload: {ser_err}"},
                status_code=400,
            )

        redis_client.hset(ACCOUNTS_HASH_KEY, account_id, payload_json)

        active_id = redis_client.get(ACTIVE_ACCOUNT_KEY)
        if isinstance(active_id, bytes):
            active_id = active_id.decode("utf-8")
        if active_id == account_id or not active_id:
            redis_client.set(ACTIVE_ACCOUNT_KEY, account_id)
            load_config_from_redis()

        cache.invalidate_dashboard(account_id)

        return {
            "status":       "success",
            "message":      f"Account '{account_id}' updated successfully.",
            "updated_keys": list(updates.keys()),
        }
    except Exception as exc:
        return JSONResponse(
            {"status": "error", "message": f"Failed to update Redis pool: {exc}"},
            status_code=500,
        )


async def _handle_config_delete(request: Request):
    from api.account_manager import load_config_from_redis
    account_id = request.query_params.get("account_id")
    if not account_id:
        try:
            body = await request.json()
            account_id = body.get("account_id")
        except Exception:
            pass

    if not account_id:
        return JSONResponse({"status": "error", "message": "Missing 'account_id' to delete."}, status_code=400)

    if _is_synthetic_env_account(account_id):
        return JSONResponse(
            {
                "status": "error",
                "message": "The .env account comes from TERABOX_COOKIE and cannot be deleted here. Remove it from the environment instead.",
            },
            status_code=400,
        )

    try:
        if not redis_client.hget(ACCOUNTS_HASH_KEY, account_id):
            return JSONResponse({"status": "error", "message": f"Account '{account_id}' not found."}, status_code=404)
        redis_client.hdel(ACCOUNTS_HASH_KEY, account_id)
        cache.invalidate_dashboard(account_id)

        active_id = redis_client.get(ACTIVE_ACCOUNT_KEY)
        if isinstance(active_id, bytes):
            active_id = active_id.decode("utf-8")

        # If deleted active account, pick next healthy or clear
        if active_id == account_id:
            get_next_healthy_account()
            load_config_from_redis()

        return {
            "status": "success",
            "message": f"Account '{account_id}' removed from pool.",
        }
    except Exception as exc:
        return JSONResponse({"status": "error", "message": f"Failed to delete account: {exc}"}, status_code=500)


async def _handle_config_get():
    from api.proxy_manager import proxy_manager
    proxy_summary = proxy_manager.get_summary()

    if not redis_client:
        return {
            "status": "success",
            "proxy_pool": proxy_summary,
            "accounts_pool": {},
            "active_account_id": None,
            "pool_size": 0,
        }

    try:
        active_id = redis_client.get(ACTIVE_ACCOUNT_KEY)
        if isinstance(active_id, bytes):
            active_id = active_id.decode("utf-8")

        raw_accounts = redis_client.hgetall(ACCOUNTS_HASH_KEY) or {}
        env_cookie = os.environ.get("TERABOX_COOKIE", "")
        env_ndus = extract_ndus(env_cookie)

        def _mask(key: str, val):
            if not val:
                return None
            if key == "cookie":
                return f"{val[:15]}...{val[-15:]}" if len(val) > 30 else "set"
            return f"{val[:4]}...{val[-4:]}" if len(val) > 8 else "set"

        pool_summary: dict = {}
        has_env_account_match = False

        for acc_id, raw_val in raw_accounts.items():
            acc_data = safe_json_loads(raw_val)
            if not acc_data:
                continue
            acc_id_str = acc_id.decode("utf-8") if isinstance(acc_id, bytes) else str(acc_id)

            acc_ndus = extract_ndus(acc_data.get("cookie", ""))
            is_env = bool(env_ndus and acc_ndus and acc_ndus == env_ndus)
            if is_env:
                has_env_account_match = True

            # If profile not yet cached and account has a cookie, fetch profile once and cache it in Redis
            if not acc_data.get("username") and not acc_data.get("email") and acc_data.get("status") == "healthy" and acc_data.get("cookie"):
                try:
                    prof = await fetch_account_profile(acc_data["cookie"], acc_data.get("bds_token"))
                    if prof:
                        acc_data.update(prof)
                        redis_client.hset(ACCOUNTS_HASH_KEY, acc_id_str, json.dumps(acc_data))
                except Exception:
                    pass

            item = {
                k: _mask(k, v) if k in ("cookie", "js_token", "bds_token", "logid") else v
                for k, v in acc_data.items()
            }
            item["is_env_account"] = is_env
            item["username"] = acc_data.get("username", "")
            item["email"] = acc_data.get("email", "")
            item["uk"] = acc_data.get("uk", "")
            item["avatar_url"] = acc_data.get("avatar_url", "")
            pool_summary[acc_id_str] = item

        # If .env has credentials but no account in Redis matches it, include it as default_env
        if env_cookie and not has_env_account_match:
            pool_summary[ENV_ACCOUNT_ID] = {
                "is_env_account": True,
                # Not stored in Redis: activate / re-test / delete do not apply.
                "synthetic": True,
                "status": "healthy",
                "cookie": _mask("cookie", env_cookie),
                "bds_token": _mask("bds_token", os.environ.get("TERABOX_BDSTOKEN", "")),
                "js_token": _mask("js_token", os.environ.get("TERABOX_JSTOKEN", "")),
                "username": "Default .env",
                "email": "",
                "uk": "",
                "avatar_url": "",
                "last_used": 0,
            }

        from downloader import get_outbound_proxy
        from api.proxy_manager import proxy_manager
        from api.config import PROXY_DOWNLOADS
        return {
            "status":            "success",
            "active_account_id": active_id,
            "outbound_proxy":    mask_proxy_url(get_outbound_proxy()),
            "proxy_pool":        proxy_manager.get_summary(),
            "proxy_downloads":   PROXY_DOWNLOADS,
            "accounts_pool":     pool_summary,
            "env_ndus_prefix":   (env_ndus[:6] + "..." + env_ndus[-4:]) if env_ndus else None,
        }
    except Exception as exc:
        return JSONResponse(
            {"status": "error", "message": f"Failed to read Redis pool: {exc}"},
            status_code=500,
        )


# ─── /api/cron/validate ──────────────────────────────────────────────

@router.api_route("/api/cron/validate", methods=["GET", "POST"])
async def cron_validate(request: Request):
    client_secret = request.query_params.get("secret")
    if not client_secret and "application/json" in request.headers.get("content-type", ""):
        try:
            body = await request.json()
            client_secret = body.get("secret")
        except Exception:
            pass

    is_master  = await check_admin(request)
    is_cron_ok = bool(
        CRON_SECRET
        and client_secret
        and hmac.compare_digest(str(client_secret), str(CRON_SECRET))
    )
    if not (is_master or is_cron_ok):
        return JSONResponse(
            {"status": "error", "message": "Unauthorized: Invalid or missing cron secret."},
            status_code=401,
        )

    accounts_checked = 0
    accounts_invalidated: list[tuple[str, str]] = []

    cleanup_result = None
    if redis_client:
        try:
            raw_accounts = redis_client.hgetall(ACCOUNTS_HASH_KEY) or {}
            to_check: list[tuple[str, str]] = []
            for acc_id, raw_val in raw_accounts.items():
                acc_id_str = acc_id.decode("utf-8") if isinstance(acc_id, bytes) else acc_id
                creds = safe_json_loads(raw_val)
                if not isinstance(creds, dict) or not creds:
                    continue
                if creds.get("status", "healthy") == "healthy":
                    cookie_val = creds.get("cookie")
                    if cookie_val:
                        to_check.append((acc_id_str, cookie_val))

            # Run the cookie checks concurrently (max 5 in flight), then
            # handle results sequentially in the original account order.
            sem = asyncio.Semaphore(5)

            async def _check(cookie_val: str):
                async with sem:
                    return await validate_session_cookie(cookie_val)

            results = await asyncio.gather(*[_check(c) for _, c in to_check])

            for (acc_id_str, _), (is_valid, msg) in zip(to_check, results):
                accounts_checked += 1
                if not is_valid:
                    if any(w in msg.lower() for w in ("transport failure", "timeout", "network", "connect")):
                        logger.warning("Account %s health check failed due to network/transport: %s (skipping invalidation)", acc_id_str, msg)
                    else:
                        mark_account_unhealthy(acc_id_str, reason=msg)
                        accounts_invalidated.append((acc_id_str, msg))
                        await send_webhook_alert(
                            f"🚨 **TeraBox Account Expired!**\n"
                            f"Account ID: `{acc_id_str}`\n"
                            f"Reason: `{msg}`\n\n"
                            f"Please refresh its cookie at `/api/admin/config`."
                        )

            # Force-rotate if the active account was just invalidated
            active_id = redis_client.get(ACTIVE_ACCOUNT_KEY)
            if isinstance(active_id, bytes):
                active_id = active_id.decode("utf-8")
            if active_id and any(a[0] == active_id for a in accounts_invalidated):
                get_next_healthy_account()
                from api.account_manager import load_config_from_redis
                load_config_from_redis()

        except Exception as exc:
            logger.warning("Cron accounts check failed: %s", exc)
    else:
        # No Redis — fall back to env cookie
        if COOKIE:
            accounts_checked += 1
            is_valid, msg = await validate_session_cookie(COOKIE)
            if not is_valid:
                accounts_invalidated.append(("default_env", msg))
                await send_webhook_alert(
                    f"🚨 **Default Env Cookie Expired!**\nReason: `{msg}`"
                )

    # Optional / scheduled storage janitor: clean files older than CLEANUP_MAX_AGE_HOURS (default 24h)
    cleanup_requested = request.query_params.get("cleanup") in ("1", "true") or (
        os.environ.get("AUTO_CLEANUP_CLOUDVIDS", "false").lower() in ("true", "1")
    )
    if cleanup_requested:
        try:
            max_age = int(os.environ.get("CLEANUP_MAX_AGE_HOURS", 24))
            cleanup_result = await cleanup_cloudvids_storage(account_id="active", max_age_hours=max_age)
        except Exception as exc:
            logger.warning("Cron storage cleanup failed: %s", exc)

    # Proxy fleet health: optional live probe + Discord/Slack when healthy count is low.
    proxy_health = await _cron_check_proxy_health(
        probe=request.query_params.get("proxies") in ("1", "true", "True"),
    )

    overall_status = "healthy"
    if accounts_invalidated or (
        proxy_health.get("total", 0) > 0
        and proxy_health.get("healthy", 0) < proxy_health.get("alert_min", 0)
    ):
        overall_status = "degraded"

    if redis_client:
        try:
            redis_client.hset("terabridge:status", values={
                "last_checked":      str(int(time.time())),
                "checked_count":     str(accounts_checked),
                "invalidated_count": str(len(accounts_invalidated)),
                "proxy_healthy":     str(proxy_health.get("healthy", 0)),
                "proxy_total":       str(proxy_health.get("total", 0)),
                "status":            overall_status,
            })
        except Exception as exc:
            logger.warning("Failed to write cron status to Redis: %s", exc)

    res_data = {
        "status":               "success",
        "checked_count":        accounts_checked,
        "invalidated_count":    len(accounts_invalidated),
        "invalidated_accounts": [a[0] for a in accounts_invalidated],
        "proxy_health":         proxy_health,
    }
    if cleanup_result:
        res_data["cleanup"] = cleanup_result
    return res_data


async def _cron_check_proxy_health(*, probe: bool = False) -> dict:
    """Summarize proxy pool health; alert when healthy count drops below threshold."""
    from api.config import PROXY_HEALTH_ALERT_MIN
    from api.proxy_manager import proxy_manager

    alert_min = max(0, int(PROXY_HEALTH_ALERT_MIN))
    result = {
        "total": proxy_manager.get_total_count(),
        "healthy": proxy_manager.get_healthy_count(),
        "alert_min": alert_min,
        "alerted": False,
        "probed": False,
    }

    if probe and result["total"] > 0:
        # Reuse the admin probe logic lightly: mark failures so dead hops drop out.
        proxies = proxy_manager.get_proxy_urls()

        async def _probe(raw_url: str):
            t0 = time.time()
            try:
                async with httpx.AsyncClient(timeout=8.0, proxy=raw_url) as client:
                    r = await client.get("https://dm.1024terabox.com/main", follow_redirects=True)
                    lat = (time.time() - t0) * 1000.0
                    if r.status_code == 200:
                        proxy_manager.mark_success(raw_url, latency_ms=lat)
                        return True
                    if r.status_code in (402, 407):
                        proxy_manager.mark_failure(
                            raw_url, reason=f"HTTP {r.status_code} proxy auth failure"
                        )
                        return False
                    return True
            except Exception as exc:
                proxy_manager.mark_failure(
                    raw_url, reason=f"Cron probe error: {str(exc)[:60]}"
                )
                return False

        probe_results = await asyncio.gather(*[_probe(p) for p in proxies])
        result["probed"] = True
        result["probe_ok"] = sum(1 for ok in probe_results if ok)
        result["healthy"] = proxy_manager.get_healthy_count()

    if result["total"] > 0 and result["healthy"] < alert_min:
        should_alert = True
        # Rate-limit repeat alerts via Redis (once per 15 minutes).
        if redis_client:
            try:
                claimed = redis_client.set(
                    "terabridge:proxy_health_alert",
                    str(int(time.time())),
                    nx=True,
                    ex=900,
                )
                # Redis/Upstash return True/OK when set; None/False when key exists.
                should_alert = bool(claimed)
            except Exception:
                should_alert = True
        if should_alert:
            result["alerted"] = True
            await send_webhook_alert(
                f"⚠️ **Proxy fleet degraded**\n"
                f"Healthy: `{result['healthy']}` / `{result['total']}` "
                f"(alert threshold: `{alert_min}`)\n"
                f"Dead/slow proxies will stay in cooldown until they recover."
            )

    return result


# ─── Cloudvids File & Storage Management Endpoints ────────────────────

async def _get_account_credentials(account_id: str | None = None) -> tuple[dict, str, str]:
    """
    Returns (cookies_dict, bdstoken, jstoken) for a given account_id or active account.
    Auto-resolves bdstoken and jstoken from cookie if not cached.
    """
    from downloader import COOKIES_DICT, BDSTOKEN, JSTOKEN
    target_cookie = COOKIE
    target_bds = BDSTOKEN
    target_js = JSTOKEN

    if redis_client:
        try:
            if not account_id:
                active_id = redis_client.get(ACTIVE_ACCOUNT_KEY)
                account_id = active_id.decode("utf-8") if isinstance(active_id, bytes) else active_id

            if account_id:
                raw = redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
                if raw:
                    data = safe_json_loads(raw)
                    target_cookie = data.get("cookie") or target_cookie
                    target_bds = data.get("bds_token") or target_bds
                    target_js = data.get("js_token") or target_js
        except Exception as exc:
            logger.warning("[Admin] Error fetching account %s credentials: %s", account_id, exc)

    cookie_dict = parse_cookies(target_cookie) if target_cookie else COOKIES_DICT.copy()

    # If bdstoken or jstoken is missing, auto-resolve
    if target_cookie and (not target_bds or not target_js):
        try:
            resolved = await resolve_tokens_from_cookie(target_cookie)
            target_bds = resolved.get("bds_token") or target_bds
            target_js = resolved.get("js_token") or target_js
            # Save resolved tokens back to Redis if possible
            if redis_client and account_id:
                raw = redis_client.hget(ACCOUNTS_HASH_KEY, account_id)
                if raw:
                    data = safe_json_loads(raw)
                    data["bds_token"] = target_bds
                    data["js_token"] = target_js
                    redis_client.hset(ACCOUNTS_HASH_KEY, account_id, json.dumps(data))
        except Exception as exc:
            logger.warning("[Admin] Token auto-resolution error for account %s: %s", account_id, exc)

    return cookie_dict, target_bds, target_js


@router.get("/api/admin/storage/quota")
async def get_storage_quota(request: Request):
    if not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: Admin API key required."}, status_code=401)

    account_id = request.query_params.get("account_id") or "active"
    force_refresh = request.query_params.get("refresh") in ("1", "true") or request.query_params.get("no_cache") in ("1", "true")

    cache_key = f"quota:{account_id}"
    if not force_refresh:
        cached = cache.get_dashboard(cache_key)
        if cached:
            return cached

    cookies_dict, bds, _ = await _get_account_credentials(account_id if account_id != "active" else None)

    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    try:
        async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=15.0) as client:
            url = f"{BASE_API}/api/quota?{qp()}&bdstoken={bds}"
            r = await client.get(url)
            data = r.json()
            if data.get("errno") != 0:
                return JSONResponse({"status": "error", "message": data.get("errmsg", "Failed to retrieve quota"), "errno": data.get("errno")}, status_code=400)

            total = data.get("total", 0)
            used = data.get("used", 0)
            free = max(total - used, 0)
            pct = round((used / total * 100), 2) if total > 0 else 0

            res = {
                "status": "success",
                "account_id": account_id,
                "total_bytes": total,
                "used_bytes": used,
                "free_bytes": free,
                "total_gb": round(total / (1024 ** 3), 2),
                "used_gb": round(used / (1024 ** 3), 2),
                "free_gb": round(free / (1024 ** 3), 2),
                "used_percent": pct,
            }
            cache.put_dashboard(cache_key, res, ttl_seconds=60)
            return res
    except Exception as exc:
        return JSONResponse({"status": "error", "message": f"Storage quota request failed: {exc}"}, status_code=500)


@router.get("/api/admin/cloudvids")
async def list_cloudvids(request: Request):
    if not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: Admin API key required."}, status_code=401)

    account_id = request.query_params.get("account_id") or "active"
    dir_path = request.query_params.get("dir") or "/cloudvids"
    page = int(request.query_params.get("page") or 1)
    num = int(request.query_params.get("num") or 100)
    force_refresh = request.query_params.get("refresh") in ("1", "true") or request.query_params.get("no_cache") in ("1", "true")

    cache_key = f"cloudvids:{account_id}:{dir_path}:{page}:{num}"
    if not force_refresh:
        cached = cache.get_dashboard(cache_key)
        if cached:
            return cached

    cookies_dict, bds, _ = await _get_account_credentials(account_id if account_id != "active" else None)
    encoded_dir = urllib.parse.quote(dir_path)

    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    try:
        async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=20.0) as client:
            url = (
                f"{BASE_API}/api/list?{qp()}&dir={encoded_dir}&order=time&desc=1"
                f"&showempty=0&page={page}&num={num}&bdstoken={bds}"
            )
            r = await client.get(url)
            data = r.json()
            errno = data.get("errno")

            # errno -9 means directory doesn't exist yet on this account
            if errno == -9:
                # Auto-create /cloudvids folder on this account
                try:
                    create_url = f"{BASE_API}/api/create?{qp()}&bdstoken={bds}"
                    await client.post(create_url, data={
                        "path": dir_path,
                        "isdir": "1",
                        "size": "0",
                        "block_list": "[]",
                        "method": "post"
                    })
                except Exception:
                    pass
                empty_res = {
                    "status": "success",
                    "account_id": account_id,
                    "dir": dir_path,
                    "count": 0,
                    "files": [],
                }
                cache.put_dashboard(cache_key, empty_res, ttl_seconds=60)
                return empty_res

            if errno != 0:
                return JSONResponse(
                    {"status": "error", "message": data.get("errmsg", "Failed to list directory"), "errno": errno},
                    status_code=400,
                )

            file_list = []
            for item in data.get("list", []):
                size_bytes = item.get("size", 0)
                raw_thumbs = item.get("thumbs") or {}
                # Sign thumbnail URL if available
                thumb_url = raw_thumbs.get("url3") or raw_thumbs.get("url2") or raw_thumbs.get("url1") or raw_thumbs.get("icon")
                proxied_thumb = None
                if thumb_url:
                    signed_t = make_signed_params(request, thumb_url, "", "", kind="thumbnail")
                    proxied_thumb = f"/api/thumbnail?url={urllib.parse.quote(thumb_url)}&{signed_t}"

                file_list.append({
                    "fs_id": str(item.get("fs_id")),
                    "filename": item.get("server_filename"),
                    "path": item.get("path"),
                    "size_bytes": size_bytes,
                    "size_mb": round(size_bytes / (1024 * 1024), 2),
                    "created_at": item.get("server_mtime") or item.get("server_ctime"),
                    "is_dir": bool(item.get("isdir")),
                    "thumbnail": proxied_thumb,
                    "raw_thumbs": raw_thumbs,
                })

            res = {
                "status": "success",
                "account_id": account_id,
                "dir": dir_path,
                "count": len(file_list),
                "files": file_list,
            }
            cache.put_dashboard(cache_key, res, ttl_seconds=60)
            return res
    except Exception as exc:
        return JSONResponse({"status": "error", "message": f"List directory failed: {exc}"}, status_code=500)


# ─── Dashboard preview player ─────────────────────────────────────────
# The <video> element cannot send the X-API-Key header, so the dashboard first
# asks (with the header) for a short-lived HMAC-signed URL, then plays that URL.
# The stream route proxies the file bytes from the account's own storage
# (filemetas dlink), passing Range through so the browser can seek.

_PREVIEW_SIG_SCOPE = "admin_preview"


async def _resolve_cloudvids_path(account_id: str, fs_id: str) -> str | None:
    """Return /cloudvids/... path for an owned file id, or None."""
    cookies_dict, bds, _ = await _get_account_credentials(account_id if account_id != "active" else None)
    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    encoded_dir = urllib.parse.quote("/cloudvids")
    list_url = (
        f"{BASE_API}/api/list?{qp()}&dir={encoded_dir}&order=time&desc=1"
        f"&page=1&num=1000&bdstoken={bds}"
    )
    async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=20.0) as client:
        listed = (await client.get(list_url)).json()
    entry = next((e for e in (listed.get("list") or []) if str(e.get("fs_id")) == fs_id), None)
    path = (entry or {}).get("path") or ""
    return path if path.startswith("/cloudvids") else None


_hls_playlist_cache: dict[str, tuple[float, str]] = {}
_HLS_PLAYLIST_TTL = 90.0


async def _fetch_cloudvids_hls(account_id: str, path: str, quality: str = "M3U8_AUTO_720") -> str | None:
    """Fetch a Terabox streaming playlist for an owned /cloudvids file path."""
    cache_key = f"{account_id}|{path}|{quality}"
    cached = _hls_playlist_cache.get(cache_key)
    if cached and (time.time() - cached[0]) < _HLS_PLAYLIST_TTL:
        return cached[1]

    cookies_dict, bds, _ = await _get_account_credentials(account_id if account_id != "active" else None)
    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    qualities = [quality, "M3U8_AUTO_480", "M3U8_AUTO_360", "M3U8_AUTO_1080"]
    # de-dupe while preserving order
    seen = set()
    qualities = [q for q in qualities if not (q in seen or seen.add(q))]
    async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=45.0) as client:
        for stype in qualities:
            url = (
                f"{BASE_API}/api/streaming?{qp()}"
                f"&path={urllib.parse.quote(path)}&type={stype}&bdstoken={bds}"
            )
            try:
                r = await client.get(url)
            except Exception as exc:
                logger.warning("cloudvids HLS probe failed (%s): %s", stype, exc)
                continue
            if r.status_code == 200 and "#EXTM3U" in r.text:
                _hls_playlist_cache[cache_key] = (time.time(), r.text)
                return r.text
    return None


@router.get("/api/admin/cloudvids/preview_url")
async def cloudvids_preview_url(request: Request):
    if not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: Admin API key required."}, status_code=401)

    fs_id = (request.query_params.get("fs_id") or "").strip()
    account_id = request.query_params.get("account_id") or "active"
    if not fs_id.isdigit():
        return JSONResponse({"status": "error", "message": "Missing or invalid 'fs_id'."}, status_code=400)

    # Prefer segmented preview. Terabox /api/streaming returns a playlist of
    # independent short MP4 clips (ftyp+moov+mdat), not MPEG-TS / CMAF — so
    # hls.js cannot play it. Progressive full-file proxy stalls on multi-GB files.
    try:
        path = await _resolve_cloudvids_path(account_id, fs_id)
        if path and await _fetch_cloudvids_hls(account_id, path):
            qs = urllib.parse.urlencode({"fs_id": fs_id, "account_id": account_id, "path": path})
            # Sign path so playlist.json can skip a second /api/list round-trip.
            signed = make_signed_params(request, fs_id, account_id, path, kind="manifest")
            if not signed:
                return JSONResponse(
                    {"status": "error", "message": "URL signing is disabled (no HMAC_SECRET/API_KEY); preview unavailable."},
                    status_code=503,
                )
            return {
                "status": "success",
                "mode": "segmented_mp4",
                "url": f"/api/admin/cloudvids/playlist.json?{qs}&{signed}",
            }
    except Exception as exc:
        logger.warning("cloudvids HLS preview probe error: %s", exc)

    qs = urllib.parse.urlencode({"fs_id": fs_id, "account_id": account_id})
    signed = make_signed_params(request, fs_id, account_id, _PREVIEW_SIG_SCOPE, kind="download")
    if not signed:
        return JSONResponse(
            {"status": "error", "message": "URL signing is disabled (no HMAC_SECRET/API_KEY); preview unavailable."},
            status_code=503,
        )
    return {
        "status": "success",
        "mode": "progressive",
        "url": f"/api/admin/cloudvids/stream?{qs}&{signed}",
    }


def _proxy_segment_url(request: Request, cdn_url: str) -> str:
    signed = make_signed_params(request, cdn_url, "", "", kind="segment")
    return (
        f"/api/admin/cloudvids/segment.ts"
        f"?url={urllib.parse.quote(cdn_url, safe='')}&{signed}"
    )


def _parse_streaming_playlist(request: Request, m3u8_text: str) -> list[dict]:
    """Parse Terabox streaming playlist into proxied MP4 segment entries."""
    segments: list[dict] = []
    pending_dur: float | None = None
    for line in m3u8_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#EXTINF:"):
            raw = line[len("#EXTINF:") :].split(",", 1)[0].strip()
            try:
                pending_dur = float(raw)
            except ValueError:
                pending_dur = 5.0
        elif line.startswith("http://") or line.startswith("https://"):
            segments.append(
                {
                    "url": _proxy_segment_url(request, line),
                    "duration": float(pending_dur if pending_dur is not None else 5.0),
                }
            )
            pending_dur = None
    return segments


def _rewrite_admin_m3u8(request: Request, m3u8_text: str) -> "Response":
    """Rewrite CDN segment URLs through our same-origin proxy to avoid CORS."""
    from fastapi.responses import Response

    rewritten: list[str] = ["#EXTM3U", "#EXT-X-VERSION:3"]
    for seg in _parse_streaming_playlist(request, m3u8_text):
        rewritten.append(f"#EXTINF:{seg['duration']:.3f},")
        rewritten.append(seg["url"])
    rewritten.append("#EXT-X-ENDLIST")

    return Response(
        content="\n".join(rewritten),
        media_type="application/vnd.apple.mpegurl",
        headers={
            "Cache-Control": "private, no-store",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
        },
    )


@router.api_route("/api/admin/cloudvids/segment.ts", methods=["GET", "OPTIONS"])
async def cloudvids_segment(request: Request):
    """Always proxy HLS segments for admin preview (never 307 to CDN)."""
    from fastapi.responses import Response, StreamingResponse
    from api.middleware import validate_safe_outbound_url
    from api.signing import verify_signature
    from api.routes.stream import _get_active_client

    if request.method == "OPTIONS":
        return Response(
            status_code=204,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Headers": "*",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
            },
        )

    url = request.query_params.get("url") or ""
    sig = request.query_params.get("sig") or ""
    exp = request.query_params.get("exp") or ""

    if not url:
        return JSONResponse({"status": "error", "message": "Missing required parameter 'url'."}, status_code=400)

    signed_ok = bool(sig and exp and verify_signature(url, "", "", sig, exp))
    if not signed_ok and not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: invalid or expired segment signature."}, status_code=401)

    if not validate_safe_outbound_url(url):
        return JSONResponse({"status": "error", "message": "Forbidden: Invalid stream host destination."}, status_code=403)

    client = _get_active_client()
    try:
        headers: dict = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
        range_header = request.headers.get("Range")
        if range_header:
            headers["Range"] = range_header

        from downloader import COOKIES_DICT
        req_ctx = client.stream(
            "GET",
            url,
            headers=headers,
            cookies=COOKIES_DICT,
            timeout=httpx.Timeout(30.0, connect=5.0),
        )
        req = await req_ctx.__aenter__()

        resp_headers: dict = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Cache-Control": "private, max-age=60",
        }
        for key in ("Content-Length", "Content-Type", "Content-Range", "Accept-Ranges"):
            if key in req.headers:
                resp_headers[key] = req.headers[key]
        # Owned Terabox streaming segments are short standalone MP4 clips.
        ctype = (resp_headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if not ctype or ctype in ("application/octet-stream", "binary/octet-stream", "video/mp2t"):
            resp_headers["Content-Type"] = "video/mp4"

        async def generate():
            try:
                async for chunk in req.aiter_bytes(chunk_size=65536):
                    yield chunk
            finally:
                await req_ctx.__aexit__(None, None, None)

        return StreamingResponse(generate(), status_code=req.status_code, headers=resp_headers)
    except Exception as exc:
        logger.exception("Admin cloudvids segment proxy error: %s", exc)
        return JSONResponse({"status": "error", "message": "Segment proxy streaming error."}, status_code=500)


async def _authorized_cloudvids_playlist(request: Request) -> tuple[str, str, str] | JSONResponse:
    """Shared auth + path resolve for manifest/playlist endpoints."""
    from api.signing import verify_signature

    fs_id = (request.query_params.get("fs_id") or "").strip()
    account_id = request.query_params.get("account_id") or "active"
    path_q = (request.query_params.get("path") or "").strip()
    sig = request.query_params.get("sig") or ""
    exp = request.query_params.get("exp") or ""
    quality = (request.query_params.get("quality") or "M3U8_AUTO_720").strip()

    if not fs_id.isdigit():
        return JSONResponse({"status": "error", "message": "Missing or invalid 'fs_id'."}, status_code=400)

    # Prefer path-bound signatures (avoids a second Terabox /api/list call).
    signed_ok = bool(
        sig and exp and (
            (path_q and verify_signature(fs_id, account_id, path_q, sig, exp))
            or verify_signature(fs_id, account_id, _PREVIEW_SIG_SCOPE, sig, exp)
        )
    )
    if not signed_ok and not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: invalid or expired preview signature."}, status_code=401)

    path = path_q if path_q.startswith("/cloudvids/") and ".." not in path_q else ""
    if not path:
        path = await _resolve_cloudvids_path(account_id, fs_id)
    if not path:
        return JSONResponse({"status": "error", "message": "File not found under /cloudvids."}, status_code=404)

    m3u8 = await _fetch_cloudvids_hls(account_id, path, quality=quality)
    if not m3u8:
        return JSONResponse(
            {"status": "error", "message": "Streaming playlist not ready yet. Try again in a moment."},
            status_code=409,
        )
    return fs_id, account_id, m3u8


@router.get("/api/admin/cloudvids/playlist.json")
async def cloudvids_playlist_json(request: Request):
    """JSON playlist of proxied short MP4 clips for admin sequential playback."""
    result = await _authorized_cloudvids_playlist(request)
    if isinstance(result, JSONResponse):
        return result
    _, _, m3u8 = result
    segments = _parse_streaming_playlist(request, m3u8)
    if not segments:
        return JSONResponse({"status": "error", "message": "Empty streaming playlist."}, status_code=409)
    total = sum(s["duration"] for s in segments)
    return {
        "status": "success",
        "mode": "segmented_mp4",
        "duration": total,
        "segments": segments,
    }


@router.get("/api/admin/cloudvids/manifest.m3u8")
async def cloudvids_manifest(request: Request):
    """Serve a rewritten playlist (kept for debugging / alternate players)."""
    result = await _authorized_cloudvids_playlist(request)
    if isinstance(result, JSONResponse):
        return result
    _, _, m3u8 = result
    return _rewrite_admin_m3u8(request, m3u8)


@router.get("/api/admin/cloudvids/stream")
async def cloudvids_stream(request: Request):
    import mimetypes
    from fastapi.responses import StreamingResponse
    from api.middleware import check_safe_redirect, validate_safe_outbound_url
    from api.signing import verify_signature

    fs_id = (request.query_params.get("fs_id") or "").strip()
    account_id = request.query_params.get("account_id") or "active"
    sig = request.query_params.get("sig") or ""
    exp = request.query_params.get("exp") or ""

    if not fs_id.isdigit():
        return JSONResponse({"status": "error", "message": "Missing or invalid 'fs_id'."}, status_code=400)

    signed_ok = bool(sig and exp and verify_signature(fs_id, account_id, _PREVIEW_SIG_SCOPE, sig, exp))
    if not signed_ok and not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: invalid or expired preview signature."}, status_code=401)

    cookies_dict, bds, _ = await _get_account_credentials(account_id if account_id != "active" else None)
    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}

    async def _filemetas_entries(client: httpx.AsyncClient, **extra: str) -> list[dict]:
        q = urllib.parse.urlencode({**extra, "bdstoken": bds})
        metas_url = f"{BASE_API}/api/filemetas?{qp()}&{q}"
        mr = await client.get(metas_url)
        metas = mr.json()
        if metas.get("errno") not in (0, None):
            return []
        raw = metas.get("list") or metas.get("info") or []
        return raw if isinstance(raw, list) else []

    async def _resolve_preview_entry(client: httpx.AsyncClient) -> dict | None:
        # Terabox's filemetas endpoint often returns an empty info[] when fsids
        # are JSON integers; string ids work. Keep int as a fallback.
        for fsids_payload in (json.dumps([fs_id]), json.dumps([int(fs_id)])):
            entries = await _filemetas_entries(
                client,
                fsids=fsids_payload,
                dlink="1",
                thumb="0",
            )
            entry = next((e for e in entries if str(e.get("fs_id")) == fs_id), None)
            if entry and entry.get("dlink"):
                return entry

        # Path-based lookup: list /cloudvids, then filemetas?target=[path].
        encoded_dir = urllib.parse.quote("/cloudvids")
        list_url = (
            f"{BASE_API}/api/list?{qp()}&dir={encoded_dir}&order=time&desc=1"
            f"&page=1&num=1000&bdstoken={bds}"
        )
        listed = (await client.get(list_url)).json()
        listed_entry = next(
            (e for e in (listed.get("list") or []) if str(e.get("fs_id")) == fs_id),
            None,
        )
        if not listed_entry:
            return None
        path = listed_entry.get("path") or ""
        if not path.startswith("/cloudvids"):
            return None
        entries = await _filemetas_entries(
            client,
            target=json.dumps([path]),
            dlink="1",
            thumb="0",
        )
        entry = next((e for e in entries if str(e.get("fs_id")) == fs_id), None)
        if entry and entry.get("dlink"):
            if not entry.get("path"):
                entry["path"] = path
            if not entry.get("server_filename"):
                entry["server_filename"] = listed_entry.get("server_filename")
            return entry
        return None

    try:
        async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=20.0) as meta_client:
            entry = await _resolve_preview_entry(meta_client)
    except Exception as exc:
        return JSONResponse({"status": "error", "message": f"File lookup failed: {exc}"}, status_code=502)

    if not entry or not entry.get("dlink"):
        return JSONResponse({"status": "error", "message": "File not found or no download link available."}, status_code=404)
    file_path = entry.get("path") or ""
    if file_path and not file_path.startswith("/cloudvids"):
        return JSONResponse({"status": "error", "message": "Only files under /cloudvids can be previewed."}, status_code=403)
    if not file_path:
        # Some filemetas responses omit path; still restrict via earlier /cloudvids list fallback.
        file_path = f"/cloudvids/{entry.get('server_filename') or 'video'}"
    dlink = entry["dlink"]
    if not validate_safe_outbound_url(dlink):
        return JSONResponse({"status": "error", "message": "Upstream link host not allowed."}, status_code=502)

    filename = entry.get("server_filename") or os.path.basename(file_path) or "video"
    up_headers = dict(headers)
    range_header = request.headers.get("Range")
    if range_header:
        up_headers["Range"] = range_header

    client = httpx.AsyncClient(
        cookies=cookies_dict,
        follow_redirects=True,
        timeout=httpx.Timeout(120.0, connect=10.0),
        event_hooks={"response": [check_safe_redirect]},
    )
    try:
        req_ctx = client.stream("GET", dlink, headers=up_headers)
        upstream = await req_ctx.__aenter__()
    except Exception as exc:
        await client.aclose()
        return JSONResponse({"status": "error", "message": f"Upstream stream failed: {exc}"}, status_code=502)

    if upstream.status_code not in (200, 206):
        status = upstream.status_code
        await req_ctx.__aexit__(None, None, None)
        await client.aclose()
        return JSONResponse({"status": "error", "message": f"Upstream returned HTTP {status}."}, status_code=502)

    resp_headers = {}
    for key in ("Content-Length", "Content-Range", "Accept-Ranges"):
        if key in upstream.headers:
            resp_headers[key] = upstream.headers[key]
    resp_headers.setdefault("Accept-Ranges", "bytes")
    upstream_ct = upstream.headers.get("Content-Type", "")
    guessed_ct = mimetypes.guess_type(filename)[0]
    if guessed_ct and (not upstream_ct or upstream_ct.startswith(("application/octet-stream", "binary/"))):
        resp_headers["Content-Type"] = guessed_ct
    else:
        resp_headers["Content-Type"] = upstream_ct or "application/octet-stream"
    resp_headers["Content-Disposition"] = f"inline; filename*=UTF-8''{urllib.parse.quote(filename)}"
    resp_headers["Cache-Control"] = "private, no-store"

    async def _body():
        try:
            async for chunk in upstream.aiter_bytes(chunk_size=262144):
                yield chunk
        finally:
            await req_ctx.__aexit__(None, None, None)
            await client.aclose()

    return StreamingResponse(_body(), status_code=upstream.status_code, headers=resp_headers)


@router.delete("/api/admin/cloudvids")
async def delete_cloudvids(request: Request):
    if not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: Admin API key required."}, status_code=401)

    account_id = request.query_params.get("account_id")
    try:
        body = await request.json()
    except Exception:
        body = {}

    paths = body.get("paths") or []
    if isinstance(paths, str):
        paths = [paths]

    if not paths:
        return JSONResponse({"status": "error", "message": "Missing 'paths' list in request body."}, status_code=400)

    # Sanity check: ensure only paths under /cloudvids can be deleted via this endpoint
    safe_paths = []
    for p in paths:
        clean = p.strip()
        if clean.startswith("/cloudvids"):
            safe_paths.append(clean)

    if not safe_paths:
        return JSONResponse({"status": "error", "message": "No valid paths under /cloudvids provided."}, status_code=400)

    cookies_dict, bds, js = await _get_account_credentials(account_id)

    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    try:
        async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=25.0) as client:
            # clienttype=1 & app_id=250528 bypasses web captcha challenge (errno 450016 "need verify")
            url = f"{BASE_API}/api/filemanager?opera=delete&async=0&onnest=fail&bdstoken={bds}&clienttype=1&app_id=250528"
            payload = {"filelist": json.dumps(safe_paths)}
            r = await client.post(url, data=payload)
            data = r.json()

            # If mobile endpoint fails, attempt xpan endpoint as fallback
            if data.get("errno") != 0:
                xpan_url = f"{BASE_API}/rest/2.0/xpan/file?method=filemanager&opera=delete&bdstoken={bds}"
                r_xpan = await client.post(xpan_url, data=payload)
                data_xpan = r_xpan.json()
                if data_xpan.get("errno") == 0:
                    data = data_xpan

            if data.get("errno") == 0:
                cache.invalidate_dashboard(account_id)
                return {
                    "status": "success",
                    "message": f"Successfully deleted {len(safe_paths)} file(s).",
                    "deleted_paths": safe_paths,
                    "terabox_response": data.get("info", []),
                }
            else:
                return JSONResponse(
                    {
                        "status": "error",
                        "message": data.get("errmsg", "TeraBox delete operation failed"),
                        "errno": data.get("errno"),
                        "request_id": data.get("request_id"),
                    },
                    status_code=400,
                )
    except Exception as exc:
        return JSONResponse({"status": "error", "message": f"Delete request failed: {exc}"}, status_code=500)


async def cleanup_cloudvids_storage(account_id: str | None = None, max_age_hours: int = 24) -> dict:
    """
    Deletes files in /cloudvids older than max_age_hours for an account (or active account).
    Prevents storage buildup and TeraBox errno -10 (full) or 12.
    """
    target_id = account_id if (account_id and account_id != "active") else None
    cookies_dict, bds, _ = await _get_account_credentials(target_id)
    if not bds:
        return {"status": "error", "message": "No valid bdstoken found for account."}

    headers = {"User-Agent": UA, "Referer": "https://dm.1024terabox.com/"}
    cutoff_time = int(time.time()) - (max_age_hours * 3600)

    try:
        async with httpx.AsyncClient(headers=headers, cookies=cookies_dict, follow_redirects=True, timeout=30.0) as client:
            encoded_dir = urllib.parse.quote("/cloudvids")
            url = f"{BASE_API}/api/list?{qp()}&dir={encoded_dir}&order=time&desc=0&showempty=0&page=1&num=1000&bdstoken={bds}"
            r = await client.get(url)
            data = r.json()
            if data.get("errno") != 0:
                return {"status": "error", "errno": data.get("errno"), "message": data.get("errmsg", "Failed to list /cloudvids")}

            files = data.get("list", [])
            paths_to_delete = []
            freed_bytes = 0
            for item in files:
                if item.get("isdir"):
                    continue
                file_time = int(item.get("server_mtime") or item.get("server_ctime") or item.get("time") or 0)
                if file_time > 0 and file_time < cutoff_time:
                    p = item.get("path")
                    if p and p.startswith("/cloudvids"):
                        paths_to_delete.append(p)
                        freed_bytes += int(item.get("size") or 0)

            if not paths_to_delete:
                return {
                    "status": "success",
                    "deleted_count": 0,
                    "freed_bytes": 0,
                    "freed_mb": 0.0,
                    "message": "No expired files found in /cloudvids.",
                }

            # Delete in batches of 50
            total_deleted = 0
            for i in range(0, len(paths_to_delete), 50):
                batch = paths_to_delete[i:i + 50]
                del_url = f"{BASE_API}/api/filemanager?opera=delete&async=0&onnest=fail&bdstoken={bds}&clienttype=1&app_id=250528"
                del_r = await client.post(del_url, data={"filelist": json.dumps(batch)})
                del_data = del_r.json()
                if del_data.get("errno") != 0:
                    xpan_url = f"{BASE_API}/rest/2.0/xpan/file?method=filemanager&opera=delete&bdstoken={bds}"
                    del_r2 = await client.post(xpan_url, data={"filelist": json.dumps(batch)})
                    del_data = del_r2.json()

                if del_data.get("errno") == 0:
                    total_deleted += len(batch)

            if total_deleted > 0:
                cache.invalidate_dashboard(account_id or "active")

            return {
                "status": "success",
                "deleted_count": total_deleted,
                "freed_bytes": freed_bytes,
                "freed_mb": round(freed_bytes / (1024 * 1024), 2),
                "message": f"Successfully deleted {total_deleted} expired file(s) from /cloudvids.",
            }
    except Exception as exc:
        logger.warning("Error running cloudvids cleanup for account %s: %s", account_id, exc)
        return {"status": "error", "message": str(exc)}


@router.post("/api/admin/cloudvids/cleanup")
async def trigger_cloudvids_cleanup(request: Request):
    if not await check_admin(request):
        return JSONResponse({"status": "error", "message": "Unauthorized: Admin API key required."}, status_code=401)

    try:
        body = await request.json()
    except Exception:
        body = {}

    account_id = request.query_params.get("account_id") or body.get("account_id") or "active"
    try:
        max_age_hours = int(request.query_params.get("max_age_hours") or body.get("max_age_hours") or 24)
    except (ValueError, TypeError):
        max_age_hours = 24

    res = await cleanup_cloudvids_storage(account_id, max_age_hours)
    return JSONResponse(res, status_code=200 if res.get("status") == "success" else 400)

