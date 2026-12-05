import os
import logging

try:
    from upstash_redis import Redis as SyncUpstashRedis
except ImportError:
    SyncUpstashRedis = None

try:
    from upstash_redis.asyncio import Redis as AsyncUpstashRedis
except ImportError:
    AsyncUpstashRedis = None

try:
    import redis as redis_sync
except ImportError:
    redis_sync = None

try:
    import redis.asyncio as redis_async
except ImportError:
    redis_async = None

logger = logging.getLogger("terabridge.redis")

# Try loading env in case it is imported standalone
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

UPSTASH_REDIS_REST_URL = os.environ.get("UPSTASH_REDIS_REST_URL")
UPSTASH_REDIS_REST_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
# Standard Redis URL, e.g. redis://redis:6379/0 or redis://:pass@127.0.0.1:6379/0
REDIS_URL = (
    os.environ.get("REDIS_URL")
    or os.environ.get("TERABRIDGE_REDIS_URL")
    or ""
).strip()

redis_client = None
async_redis_client = None


def _init_standard_redis(url: str):
    """Prefer local/standard Redis when REDIS_URL is set (avoids Upstash request caps)."""
    global redis_client, async_redis_client
    if redis_sync is None:
        logger.error("redis package not installed; cannot use REDIS_URL=%s", url.split("@")[-1])
        return False
    try:
        redis_client = redis_sync.Redis.from_url(url, decode_responses=True)
        # Fail fast if the server is unreachable
        redis_client.ping()
        logger.info("Initialized sync Redis client via REDIS_URL.")
    except Exception as e:
        logger.error("Failed to initialize sync Redis via REDIS_URL: %s", e)
        redis_client = None
        return False

    if redis_async is not None:
        try:
            async_redis_client = redis_async.Redis.from_url(url, decode_responses=True)
            logger.info("Initialized async Redis client via REDIS_URL.")
        except Exception as e:
            logger.error("Failed to initialize async Redis via REDIS_URL: %s", e)
            async_redis_client = None
    return True


def _init_upstash(url: str, token: str):
    global redis_client, async_redis_client
    if SyncUpstashRedis is not None:
        try:
            redis_client = SyncUpstashRedis(url=url, token=token)
            logger.info("Initialized sync Upstash Redis client.")
        except Exception as e:
            logger.error("Failed to initialize sync Upstash Redis: %s", e)
            redis_client = None

    if AsyncUpstashRedis is not None:
        try:
            async_redis_client = AsyncUpstashRedis(url=url, token=token)
            logger.info("Initialized async Upstash Redis client.")
        except Exception as e:
            logger.error("Failed to initialize async Upstash Redis: %s", e)
            async_redis_client = None
    elif not AsyncUpstashRedis:
        logger.warning("AsyncRedis not available; falling back to sync or local in-memory.")


if REDIS_URL:
    _init_standard_redis(REDIS_URL)
elif UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN:
    _init_upstash(UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN)
else:
    logger.info("No Redis credentials detected. Caching and Rate Limiting will use local in-memory.")


def get_async_redis():
    """Return the active async Redis client, or None."""
    global async_redis_client
    return async_redis_client
