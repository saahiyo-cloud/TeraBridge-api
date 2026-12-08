"""
api/proxy_manager.py — Smart multi-proxy pool manager for TeraBridge.

Features:
- Multi-proxy pool support (Webshare, BrightData, residential, datacenter, etc.).
- Normalization of proxies (e.g. 'IP:PORT:USER:PASS', 'http://USER:PASS@IP:PORT').
- Round-robin load balancing across healthy proxies.
- Auto-quarantine & Cooldown: when a proxy triggers TeraBox WAF 'need verify' (400141),
  transfer rate-limits (400810), payment/auth errors (402, 407), or connection timeouts,
  it is quarantined for a cooldown period (default: 300s) and automatically re-tested later.
- ContextVars-based per-request binding: ensures all chained calls within a single
  resolve task (refresh tokens, shorturlinfo, list, transfer) share the exact same
  proxy and session cookies without race conditions under concurrency.
- Redis persistence: pool configuration and health state synced with Redis.
- Fallback resilience: if all proxies are quarantined, best-effort selection uses
  the proxy closest to recovery.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import re
import sys
import time
import urllib.parse
from contextlib import asynccontextmanager
import threading
from typing import Any

import httpx

logger = logging.getLogger("terabridge.proxy_manager")
if not logger.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(_h)
logger.setLevel(logging.INFO)

REDIS_PROXY_POOL_KEY = "terabridge:proxy_pool"
REDIS_SINGLE_PROXY_KEY = "terabridge:outbound_proxy"
DEFAULT_COOLDOWN_SECONDS = 300.0  # 5 minutes
# Envelope version for Redis payloads. Legacy bare lists are treated as revision 0.
REDIS_POOL_PAYLOAD_VERSION = 1


# ─── URL Normalization & Masking ──────────────────────────────────────

def normalize_proxy(raw: str | None) -> str | None:
    """
    Normalize various proxy string formats to standard HTTP/SOCKS URL.

    Supported formats:
      - 'IP:PORT:USER:PASS' -> 'http://USER:PASS@IP:PORT'
      - 'IP:PORT'           -> 'http://IP:PORT'
      - 'http://USER:PASS@IP:PORT' (unchanged)
      - 'https://...', 'socks5://...'
    """
    if not raw:
        return None

    cleaned = raw.strip()
    # Remove outer quotes or commas if pasted with punctuation
    cleaned = cleaned.strip("\"' \t\r\n,;")
    if not cleaned:
        return None

    # Already has a recognized URL scheme
    if re.match(r"^(https?|socks5h?|socks4a?)://", cleaned, re.IGNORECASE):
        try:
            parsed = urllib.parse.urlsplit(cleaned)
            if parsed.hostname and parsed.port:
                return cleaned
        except Exception:
            return None

    # Format: IP:PORT:USER:PASS (common proxy provider export format, e.g. Webshare)
    parts = cleaned.split(":")
    if len(parts) == 4:
        host, port_str, user, password = parts
        try:
            port = int(port_str)
            if 1 <= port <= 65535:
                # URL encode username and password in case of special characters
                safe_user = urllib.parse.quote(user, safe="")
                safe_pass = urllib.parse.quote(password, safe="")
                return f"http://{safe_user}:{safe_pass}@{host}:{port}"
        except ValueError:
            pass

    # Format: IP:PORT
    if len(parts) == 2:
        host, port_str = parts
        try:
            port = int(port_str)
            if 1 <= port <= 65535:
                return f"http://{host}:{port}"
        except ValueError:
            pass

    return None


def mask_proxy(url: str | None) -> str | None:
    """Return proxy URL with password masked for safe logging and UI display."""
    if not url:
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.username:
            netloc = f"{parsed.username}:***@{parsed.hostname}"
            if parsed.port:
                netloc += f":{parsed.port}"
            return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        return url
    except Exception:
        return url


# ─── Proxy Entry Model ────────────────────────────────────────────────

class ProxyEntry:
    def __init__(
        self,
        url: str,
        raw: str | None = None,
        status: str = "healthy",
        cooldown_until: float = 0.0,
        last_used: float = 0.0,
        success_count: int = 0,
        failure_count: int = 0,
        consecutive_failures: int = 0,
        last_error: str | None = None,
        added_at: float | None = None,
        latency_ewma_ms: float | None = None,
        latency_samples: int = 0,
    ):
        self.url = url
        self.raw = raw or url
        self.status = status  # 'healthy' | 'cooldown' | 'disabled'
        self.cooldown_until = float(cooldown_until or 0.0)
        self.last_used = float(last_used or 0.0)
        self.success_count = int(success_count or 0)
        self.failure_count = int(failure_count or 0)
        self.consecutive_failures = int(consecutive_failures or 0)
        self.last_error = last_error
        self.added_at = float(added_at or time.time())
        # Exponential moving average of observed RTT (ms). None = unknown.
        self.latency_ewma_ms = (
            float(latency_ewma_ms) if latency_ewma_ms is not None else None
        )
        self.latency_samples = int(latency_samples or 0)

    def is_cooling_down(self) -> bool:
        if self.status != "cooldown":
            return False
        if time.time() >= self.cooldown_until:
            # Cooldown expired: promote back to healthy (probation)
            self.status = "healthy"
            return False
        return True

    def cooldown_remaining(self) -> int:
        if not self.is_cooling_down():
            return 0
        return max(0, int(self.cooldown_until - time.time()))

    def record_latency(self, latency_ms: float, alpha: float = 0.3) -> None:
        """Update EWMA latency from a successful probe/resolve sample."""
        try:
            sample = float(latency_ms)
        except (TypeError, ValueError):
            return
        if sample <= 0:
            return
        if self.latency_ewma_ms is None:
            self.latency_ewma_ms = sample
        else:
            self.latency_ewma_ms = (alpha * sample) + ((1.0 - alpha) * self.latency_ewma_ms)
        self.latency_samples += 1

    def to_dict(self) -> dict[str, Any]:
        cooling = self.is_cooling_down()
        return {
            "url": mask_proxy(self.url),
            "status": "cooldown" if cooling else self.status,
            "cooldown_remaining": self.cooldown_remaining(),
            "cooldown_until": int(self.cooldown_until) if self.cooldown_until else 0,
            "last_used": int(self.last_used) if self.last_used else None,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "consecutive_failures": self.consecutive_failures,
            "last_error": self.last_error,
            "added_at": int(self.added_at),
            "latency_ewma_ms": round(self.latency_ewma_ms, 1) if self.latency_ewma_ms is not None else None,
            "latency_samples": self.latency_samples,
        }

    def serialize_for_redis(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "raw": self.raw,
            "status": self.status,
            "cooldown_until": self.cooldown_until,
            "last_used": self.last_used,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "consecutive_failures": self.consecutive_failures,
            "last_error": self.last_error,
            "added_at": self.added_at,
            "latency_ewma_ms": self.latency_ewma_ms,
            "latency_samples": self.latency_samples,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProxyEntry:
        return cls(
            url=data.get("url", ""),
            raw=data.get("raw"),
            status=data.get("status", "healthy"),
            cooldown_until=data.get("cooldown_until", 0.0),
            last_used=data.get("last_used", 0.0),
            success_count=data.get("success_count", 0),
            failure_count=data.get("failure_count", 0),
            consecutive_failures=data.get("consecutive_failures", 0),
            last_error=data.get("last_error"),
            added_at=data.get("added_at"),
            latency_ewma_ms=data.get("latency_ewma_ms"),
            latency_samples=data.get("latency_samples", 0),
        )


# ─── Context Variables ────────────────────────────────────────────────

_current_proxy_client: contextvars.ContextVar[httpx.AsyncClient | None] = contextvars.ContextVar(
    "current_proxy_client", default=None
)
_current_proxy_url: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "current_proxy_url", default=None
)
_current_proxy_entry: contextvars.ContextVar[ProxyEntry | None] = contextvars.ContextVar(
    "current_proxy_entry", default=None
)


class ProxyContext:
    def __init__(
        self,
        proxy_url: str | None,
        entry: ProxyEntry | None,
        client: httpx.AsyncClient | None,
    ):
        self.proxy_url = proxy_url
        self.entry = entry
        self.client = client


# ─── Proxy Pool Manager ───────────────────────────────────────────────

class ProxyPoolManager:
    def __init__(self, persist_to_redis: bool = True):
        self._entries: list[ProxyEntry] = []
        self._clients: dict[str, httpx.AsyncClient] = {}
        self._client_loops: dict[str, asyncio.AbstractEventLoop] = {}
        self._rr_index: int = 0
        self._thread_lock = threading.RLock()
        self._initialized = False
        self._persist_to_redis = persist_to_redis
        # Monotonic membership revision. Admin set/clear/add bumps this; health-only
        # Redis writes are refused when a newer revision already exists (stops stale
        # gunicorn workers / sibling deploys from resurrecting an old proxy list).
        self._revision: int = 0

    def get_total_count(self) -> int:
        with self._thread_lock:
            return len(self._entries)

    def get_healthy_count(self) -> int:
        with self._thread_lock:
            return sum(1 for e in self._entries if not e.is_cooling_down())

    def get_proxy_urls(self) -> list[str]:
        """Return the unmasked proxy URLs for internal use only (never send to clients)."""
        with self._thread_lock:
            return [e.url for e in self._entries]

    def get_summary(self) -> dict[str, Any]:
        with self._thread_lock:
            healthy = 0
            cooldown = 0
            proxies_data = []
            for e in self._entries:
                d = e.to_dict()
                if d["status"] == "cooldown":
                    cooldown += 1
                elif d["status"] == "healthy":
                    healthy += 1
                proxies_data.append(d)

            return {
                "total": len(self._entries),
                "healthy": healthy,
                "cooldown": cooldown,
                "revision": self._revision,
                "proxies": proxies_data,
            }

    # ── Proxy Pool Mutation ──────────────────────────────────────────

    def parse_proxy_inputs(self, proxy_inputs: list[str] | str | None) -> list[str]:
        """Parse arbitrary user inputs (lines, comma-separated, or list) into normalized URLs."""
        if not proxy_inputs:
            return []

        raw_list: list[str] = []
        if isinstance(proxy_inputs, str):
            # Split by newlines, carriage returns, or commas
            lines = re.split(r"[\r\n,]+", proxy_inputs)
            raw_list.extend(lines)
        elif isinstance(proxy_inputs, (list, tuple, set)):
            for item in proxy_inputs:
                if isinstance(item, str):
                    raw_list.extend(re.split(r"[\r\n,]+", item))

        normalized_urls: list[str] = []
        seen = set()
        for item in raw_list:
            norm = normalize_proxy(item)
            if norm and norm not in seen:
                seen.add(norm)
                normalized_urls.append(norm)

        return normalized_urls

    def set_proxies(self, proxy_inputs: list[str] | str | None) -> int:
        """Replace the entire proxy pool with the given inputs."""
        new_urls = self.parse_proxy_inputs(proxy_inputs)
        with self._thread_lock:
            existing_map = {e.url: e for e in self._entries}

            new_entries: list[ProxyEntry] = []
            for url in new_urls:
                if url in existing_map:
                    new_entries.append(existing_map[url])
                else:
                    new_entries.append(ProxyEntry(url=url))

            # Close clients for removed proxies
            new_url_set = set(new_urls)
            for url, client in list(self._clients.items()):
                if url not in new_url_set:
                    try:
                        if not client.is_closed:
                            asyncio.create_task(client.aclose())
                    except Exception:
                        pass
                    self._clients.pop(url, None)
                    self._client_loops.pop(url, None)

            self._entries = new_entries
            self._rr_index = 0
            self.save_to_redis(membership_change=True)
            logger.info(
                "Proxy pool updated: %d active proxies (revision=%d)",
                len(self._entries),
                self._revision,
            )
            return len(self._entries)

    def add_proxies(self, proxy_inputs: list[str] | str | None) -> int:
        """Add new proxies to the pool without clearing existing ones."""
        new_urls = self.parse_proxy_inputs(proxy_inputs)
        with self._thread_lock:
            existing_urls = {e.url for e in self._entries}
            added = 0
            for url in new_urls:
                if url not in existing_urls:
                    self._entries.append(ProxyEntry(url=url))
                    existing_urls.add(url)
                    added += 1

            if added > 0:
                self.save_to_redis(membership_change=True)
                logger.info(
                    "Added %d new proxies to pool (total: %d, revision=%d)",
                    added,
                    len(self._entries),
                    self._revision,
                )
            return added

    def clear_proxies(self) -> None:
        """Clear all proxies from the pool."""
        with self._thread_lock:
            for client in self._clients.values():
                try:
                    if not client.is_closed:
                        asyncio.create_task(client.aclose())
                except Exception:
                    pass
            self._clients.clear()
            self._client_loops.clear()
            self._entries.clear()
            self._rr_index = 0
            self.save_to_redis(membership_change=True)
            logger.info("Proxy pool cleared (revision=%d)", self._revision)

    # ── Proxy Selection & Context ─────────────────────────────────────

    def get_next_proxy(self) -> ProxyEntry | None:
        """
        Select the next eligible proxy, preferring lower observed latency.

        Healthy proxies with known EWMA latency are ranked fastest-first; we
        round-robin within the fastest third (min 3) so load still spreads.
        Unknown-latency proxies are treated as slower so they get explored less
        once the pool has real samples. If all proxies are cooling down, returns
        the proxy closest to cooldown expiration as a best-effort fallback.
        """
        with self._thread_lock:
            if not self._entries:
                return None

            # Check and update cooldown states
            eligible = [e for e in self._entries if not e.is_cooling_down()]

            if eligible:
                def _latency_score(e: ProxyEntry) -> float:
                    if e.latency_ewma_ms is None or e.latency_ewma_ms <= 0:
                        # Prefer exploring unknowns over known-slow, but not over known-fast.
                        return 3500.0
                    return float(e.latency_ewma_ms)

                ranked = sorted(eligible, key=_latency_score)
                top_n = max(3, (len(ranked) + 2) // 3)
                pool = ranked[:top_n]
                entry = pool[self._rr_index % len(pool)]
                self._rr_index = (self._rr_index + 1) % len(pool)
                entry.last_used = time.time()
                return entry

            # All proxies in cooldown. If most failures are hard auth/billing
            # (402/407), fall back to DIRECT — best-effort on a dead provider
            # just turns every resolve into "Transport ... 402 Payment Required".
            hard_auth = 0
            for e in self._entries:
                err = (e.last_error or "").lower()
                if any(
                    token in err
                    for token in (
                        "402",
                        "407",
                        "payment required",
                        "proxy authentication",
                        "proxyerror",
                    )
                ):
                    hard_auth += 1
            if hard_auth >= max(1, (len(self._entries) + 1) // 2):
                logger.warning(
                    "All %d proxies in cooldown with auth/payment failures "
                    "(%d hard) — falling back to direct (no proxy)",
                    len(self._entries),
                    hard_auth,
                )
                return None

            # Soft/transient cooldowns: pick the proxy that recovers soonest.
            entry = min(self._entries, key=lambda e: e.cooldown_until)
            entry.last_used = time.time()
            logger.warning(
                "All %d proxies in cooldown. Best-effort selection: %s (quarantine remaining: %ds)",
                len(self._entries),
                mask_proxy(entry.url),
                entry.cooldown_remaining(),
            )
            return entry

    def get_entry_by_url(self, url: str | None) -> ProxyEntry | None:
        if not url:
            return None
        norm = normalize_proxy(url)
        with self._thread_lock:
            for e in self._entries:
                if e.url == norm or e.url == url:
                    return e
        return None

    def get_client_for_proxy(self, proxy_url: str | None) -> httpx.AsyncClient | None:
        """Return or create an httpx.AsyncClient configured for the given proxy URL.

        Pass ``proxy_url=None`` / empty to get a shared *direct* (no-proxy) client.
        This matters when the pool is payment-dead: resolve must not fall through
        to ``downloader.OUTBOUND_PROXY`` still pointing at a 402 gateway.
        """
        key = proxy_url or "__direct__"

        current_loop = None
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

        client = self._clients.get(key)
        loop = self._client_loops.get(key)

        if client is None or client.is_closed or (current_loop is not None and loop != current_loop):
            # Deferred import from downloader to prevent circular startup import
            from downloader import HEADERS, COOKIES_DICT
            limits = httpx.Limits(max_keepalive_connections=20, max_connections=50, keepalive_expiry=60.0)
            try:
                from api.config import PROXY_CONNECT_TIMEOUT_SECONDS, PROXY_READ_TIMEOUT_SECONDS
                connect_t = float(PROXY_CONNECT_TIMEOUT_SECONDS)
                read_t = float(PROXY_READ_TIMEOUT_SECONDS)
            except Exception:
                connect_t, read_t = 8.0, 20.0
            client = httpx.AsyncClient(
                headers=HEADERS,
                cookies=COOKIES_DICT,
                limits=limits,
                # Fail fast so resolve/stream can rotate to the next proxy.
                timeout=httpx.Timeout(connect=connect_t, read=read_t, write=20.0, pool=10.0),
                proxy=proxy_url or None,
                http2=False if proxy_url else True,
            )
            self._clients[key] = client
            if current_loop:
                self._client_loops[key] = current_loop
        else:
            # Ensure cookies are in sync
            try:
                from downloader import COOKIES_DICT
                for k, v in COOKIES_DICT.items():
                    client.cookies.set(k, v)
            except Exception:
                pass

        return client

    def sync_cookies(self, cookies: dict[str, str]) -> None:
        """Update cookies on all active proxy clients."""
        for client in self._clients.values():
            try:
                if not client.is_closed:
                    for k, v in cookies.items():
                        client.cookies.set(k, v)
            except Exception:
                pass

    @asynccontextmanager
    async def acquire_context(self, proxy_override: str | None = None):
        """
        Context manager that binds a selected proxy to the current asyncio Task.

        Any call to downloader.get_session() inside this context block will
        route through the selected proxy.
        """
        entry: ProxyEntry | None = None
        if proxy_override:
            entry = self.get_entry_by_url(proxy_override)
            proxy_url = entry.url if entry else normalize_proxy(proxy_override)
        else:
            entry = self.get_next_proxy()
            proxy_url = entry.url if entry else None

        # Always bind a client: proxy or direct. Leaving client=None lets
        # downloader.get_session() reuse a stale OUTBOUND_PROXY and re-hit 402s.
        client = self.get_client_for_proxy(proxy_url)

        token_client = _current_proxy_client.set(client)
        token_url = _current_proxy_url.set(proxy_url)
        token_entry = _current_proxy_entry.set(entry)

        ctx = ProxyContext(proxy_url=proxy_url, entry=entry, client=client)
        try:
            yield ctx
        finally:
            _current_proxy_client.reset(token_client)
            _current_proxy_url.reset(token_url)
            _current_proxy_entry.reset(token_entry)

    def get_current_session(self) -> httpx.AsyncClient | None:
        """Return the current context-bound proxy client, or None."""
        return _current_proxy_client.get()

    def get_current_proxy_url(self) -> str | None:
        """Return the current context-bound proxy URL, or None."""
        return _current_proxy_url.get()

    # ── Feedback & Quarantine ─────────────────────────────────────────

    def mark_success(self, proxy_url: str | None, latency_ms: float | None = None) -> None:
        """Record a successful request through this proxy (optional RTT sample)."""
        if not proxy_url:
            return
        with self._thread_lock:
            entry = self.get_entry_by_url(proxy_url)
            if entry:
                entry.success_count += 1
                entry.consecutive_failures = 0
                entry.status = "healthy"
                entry.last_error = None
                if latency_ms is not None:
                    entry.record_latency(latency_ms)

    def mark_failure(
        self,
        proxy_url: str | None,
        reason: str,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    ) -> None:
        """Quarantine a proxy after a failure or rate-limit with smart transient handling."""
        if not proxy_url:
            return
        with self._thread_lock:
            entry = self.get_entry_by_url(proxy_url)
            if entry:
                entry.failure_count += 1
                entry.consecutive_failures += 1
                entry.last_error = reason

                reason_lower = reason.lower()
                is_hard_waf_or_auth = any(
                    w in reason_lower
                    for w in ("400141", "400810", "402", "407", "waf", "captcha", "forbidden", "unauthorized")
                )

                # For transient network timeouts, allow 1 retry before hard-quarantining
                if not is_hard_waf_or_auth and entry.consecutive_failures < 2:
                    # Soft cooldown: brief 15s pause so next immediate request picks another proxy
                    entry.cooldown_until = time.time() + min(15.0, cooldown_seconds)
                    logger.info(
                        "Proxy %s transient hiccup (1/2). Soft backoff 15s: %s",
                        mask_proxy(proxy_url),
                        reason,
                    )
                    self._persist_health_or_resync()
                    return

                # Hard quarantine with exponential backoff on repeated failures
                backoff_mult = min(6, 2 ** max(0, entry.consecutive_failures - 1))
                effective_cooldown = min(1800.0, cooldown_seconds * backoff_mult)
                entry.status = "cooldown"
                entry.cooldown_until = time.time() + effective_cooldown
                logger.warning(
                    "Quarantining proxy %s for %ds (failures=%d). Reason: %s",
                    mask_proxy(proxy_url),
                    int(effective_cooldown),
                    entry.consecutive_failures,
                    reason,
                )
                if self._persist_to_redis:
                    try:
                        from api.metrics import record_event
                        record_event(
                            "proxy_quarantine",
                            f"Proxy {mask_proxy(proxy_url)} quarantined for {int(effective_cooldown)}s: {reason}",
                            level="warning",
                        )
                    except Exception:
                        pass
                self._persist_health_or_resync()

    def _persist_health_or_resync(self) -> None:
        """Write health state, or adopt a newer Redis membership if we are stale."""
        if self.save_to_redis(membership_change=False):
            return
        # Another worker/deploy already replaced the pool — drop local stale membership.
        try:
            self.load_from_redis()
        except Exception as exc:
            logger.warning("Failed to resync proxy pool after stale health save: %s", exc)

    async def probe_quarantined_proxies(self) -> dict[str, Any]:
        """
        Actively verifies proxies that are nearing or past their cooldown expiration.
        If a proxy is unblocked by TeraBox, restores it to healthy.
        If still blocked, extends its cooldown without impacting live user requests.
        """
        with self._thread_lock:
            cooling = [
                e for e in self._entries
                if e.status == "cooldown" and time.time() >= (e.cooldown_until - 30.0)
            ]

        if not cooling:
            return {"probed": 0, "restored": 0, "extended": 0}

        restored = 0
        extended = 0

        async def _test_cooling_entry(entry: ProxyEntry):
            nonlocal restored, extended
            raw_url = entry.url
            try:
                # Lightweight probe using HEAD to dm.1024terabox.com/main
                async with httpx.AsyncClient(timeout=8.0, proxy=raw_url) as client:
                    r = await client.head("https://dm.1024terabox.com/main", follow_redirects=False)
                    if r.status_code in (200, 301, 302):
                        with self._thread_lock:
                            entry.status = "healthy"
                            entry.consecutive_failures = 0
                            entry.last_error = None
                        restored += 1
                        logger.info(
                            "Quarantined proxy %s successfully re-verified and restored to healthy",
                            mask_proxy(raw_url),
                        )
                        return
            except Exception:
                pass

            # Still blocked or failed probe -> extend cooldown
            with self._thread_lock:
                entry.cooldown_until = time.time() + DEFAULT_COOLDOWN_SECONDS
                entry.last_error = "Pre-flight probe failed: TeraBox still blocking or timing out"
            extended += 1
            logger.info(
                "Quarantined proxy %s failed pre-flight re-probe; cooldown extended",
                mask_proxy(raw_url),
            )

        await asyncio.gather(*[_test_cooling_entry(e) for e in cooling], return_exceptions=True)
        if restored > 0 or extended > 0:
            self._persist_health_or_resync()

        return {"probed": len(cooling), "restored": restored, "extended": extended}

    # ── Redis Persistence ─────────────────────────────────────────────

    @staticmethod
    def _parse_redis_pool_payload(raw_data: str | bytes | None) -> tuple[int, list | None]:
        """
        Return (revision, entries_list_or_None).

        ``entries_list`` is:
          - ``[]`` for an intentional empty pool
          - a non-empty list of entry dicts/strings
          - ``None`` when the key is missing / unparseable
        """
        if raw_data is None:
            return 0, None
        if isinstance(raw_data, bytes):
            raw_data = raw_data.decode("utf-8")
        if not raw_data:
            return 0, None
        try:
            parsed = json.loads(raw_data)
        except Exception:
            return 0, None

        if isinstance(parsed, dict) and "entries" in parsed:
            rev = parsed.get("revision", 0)
            try:
                rev = int(rev)
            except (TypeError, ValueError):
                rev = 0
            entries = parsed.get("entries")
            if not isinstance(entries, list):
                return rev, None
            return rev, entries

        # Legacy: bare JSON list of entries
        if isinstance(parsed, list):
            return 0, parsed
        return 0, None

    def _entries_from_redis_items(self, entries_list: list) -> list[ProxyEntry]:
        loaded: list[ProxyEntry] = []
        for item in entries_list:
            if isinstance(item, dict) and item.get("url"):
                loaded.append(ProxyEntry.from_dict(item))
            elif isinstance(item, str):
                norm = normalize_proxy(item)
                if norm:
                    loaded.append(ProxyEntry(url=norm, raw=item))
        return loaded

    def _apply_loaded_entries(self, loaded: list[ProxyEntry], revision: int) -> None:
        with self._thread_lock:
            existing_map = {e.url: e for e in self._entries}
            merged: list[ProxyEntry] = []
            for entry in loaded:
                if entry.url in existing_map:
                    curr = existing_map[entry.url]
                    entry.success_count = max(entry.success_count, curr.success_count)
                    entry.failure_count = max(entry.failure_count, curr.failure_count)
                    # Keep the fresher cooldown/error from Redis when present
                    if entry.consecutive_failures < curr.consecutive_failures and entry.status == "healthy":
                        entry.consecutive_failures = curr.consecutive_failures
                merged.append(entry)

            active_urls = {e.url for e in merged}
            for url, cl in list(self._clients.items()):
                if url not in active_urls:
                    try:
                        if not cl.is_closed:
                            asyncio.create_task(cl.aclose())
                    except Exception:
                        pass
                    self._clients.pop(url, None)
                    self._client_loops.pop(url, None)

            self._entries = merged
            self._revision = max(0, int(revision))
            self._rr_index = 0

    def load_from_redis(self) -> None:
        """Load proxy pool state from Redis, with fallback to env vars."""
        if not self._persist_to_redis:
            return
        import os
        from api.redis_client import redis_client

        if redis_client:
            try:
                raw_data = redis_client.get(REDIS_PROXY_POOL_KEY)
                revision, entries_list = self._parse_redis_pool_payload(raw_data)
                if entries_list is not None and not entries_list:
                    # Intentional empty pool — do not fall back to env proxies.
                    with self._thread_lock:
                        for url, cl in list(self._clients.items()):
                            try:
                                if not cl.is_closed:
                                    asyncio.create_task(cl.aclose())
                            except Exception:
                                pass
                        self._clients.clear()
                        self._client_loops.clear()
                        self._entries = []
                        self._rr_index = 0
                        self._revision = revision
                    logger.info(
                        "Proxy pool in Redis is intentionally empty (direct mode, revision=%d)",
                        revision,
                    )
                    return
                if entries_list:
                    loaded = self._entries_from_redis_items(entries_list)
                    if loaded:
                        with self._thread_lock:
                            # Ignore older Redis snapshots once we have a newer local membership.
                            if revision < self._revision and self._entries:
                                logger.debug(
                                    "Skipping Redis proxy load (local revision %d > redis %d)",
                                    self._revision,
                                    revision,
                                )
                                return
                        self._apply_loaded_entries(loaded, revision)
                        logger.info(
                            "Loaded and synchronized %d proxies from Redis pool (revision=%d)",
                            len(loaded),
                            revision,
                        )
                        return
            except Exception as exc:
                logger.warning("Failed to load proxy pool from Redis: %s", exc)

            # Check if legacy single proxy is stored in Redis
            try:
                single = redis_client.get(REDIS_SINGLE_PROXY_KEY)
                if isinstance(single, bytes):
                    single = single.decode("utf-8")
                if single:
                    norm = normalize_proxy(single)
                    if norm:
                        with self._thread_lock:
                            if self._revision > 0 and self._entries:
                                return
                            self._entries = [ProxyEntry(url=norm, raw=single)]
                            self._revision = 0
                        logger.info("Imported single proxy from Redis: %s", mask_proxy(norm))
                        return
            except Exception:
                pass

        # Fallback to environment variables (membership write bumps revision)
        env_proxies = os.environ.get("TERABOX_OUTBOUND_PROXIES")
        if env_proxies:
            self.set_proxies(env_proxies)
        else:
            single_env = (
                os.environ.get("TERABOX_OUTBOUND_PROXY")
                or os.environ.get("OUTBOUND_PROXY")
                or os.environ.get("HTTPS_PROXY")
                or os.environ.get("HTTP_PROXY")
            )
            if single_env:
                norm = normalize_proxy(single_env)
                if norm:
                    with self._thread_lock:
                        self._entries = [ProxyEntry(url=norm, raw=single_env)]
                    logger.info("Configured default proxy from env: %s", mask_proxy(norm))

    def save_to_redis(self, membership_change: bool = False) -> bool:
        """
        Persist current proxy pool state to Redis.

        ``membership_change=True`` (set/clear/add): bump revision and overwrite.
        ``membership_change=False`` (health/cooldown): only write when local
        revision still matches Redis and URL membership is unchanged — prevents
        stale workers from resurrecting an old proxy list.
        """
        if not self._persist_to_redis:
            return True
        from api.redis_client import redis_client
        if not redis_client:
            return True
        try:
            with self._thread_lock:
                local_urls = [e.url for e in self._entries]
                local_entries_payload = [e.serialize_for_redis() for e in self._entries]
                local_rev = self._revision

            remote_raw = redis_client.get(REDIS_PROXY_POOL_KEY)
            remote_rev, remote_entries = self._parse_redis_pool_payload(remote_raw)
            remote_urls: list[str] = []
            if remote_entries:
                for item in remote_entries:
                    if isinstance(item, dict) and item.get("url"):
                        remote_urls.append(item["url"])
                    elif isinstance(item, str):
                        norm = normalize_proxy(item)
                        if norm:
                            remote_urls.append(norm)

            if membership_change:
                new_rev = max(local_rev, remote_rev) + 1
                with self._thread_lock:
                    self._revision = new_rev
                    local_entries_payload = [e.serialize_for_redis() for e in self._entries]
                    local_urls = [e.url for e in self._entries]
            else:
                if remote_entries is not None and remote_rev > local_rev:
                    logger.info(
                        "Skipping stale proxy health save (local revision %d < redis %d)",
                        local_rev,
                        remote_rev,
                    )
                    return False
                if remote_entries is not None and set(remote_urls) != set(local_urls):
                    logger.info(
                        "Skipping proxy health save: local membership (%d) != redis (%d)",
                        len(local_urls),
                        len(remote_urls),
                    )
                    return False
                new_rev = max(local_rev, remote_rev)

            payload = json.dumps(
                {
                    "v": REDIS_POOL_PAYLOAD_VERSION,
                    "revision": new_rev,
                    "updated_at": int(time.time()),
                    "entries": local_entries_payload,
                }
            )
            redis_client.set(REDIS_PROXY_POOL_KEY, payload)
            if local_urls:
                redis_client.set(REDIS_SINGLE_PROXY_KEY, local_urls[0])
            else:
                redis_client.delete(REDIS_SINGLE_PROXY_KEY)
            return True
        except Exception as exc:
            logger.warning("Failed to persist proxy pool to Redis: %s", exc)
            return False

    async def close_all(self) -> None:
        """Close all cached HTTP clients on shutdown."""
        for client in self._clients.values():
            try:
                if not client.is_closed:
                    await client.aclose()
            except Exception:
                pass
        self._clients.clear()
        self._client_loops.clear()


# Global Singleton Instance
proxy_manager = ProxyPoolManager()
