import time

import valkey

from loresight import config

valkey_client = None
if config.heartbeat_enabled:
    valkey_client = valkey.Valkey(
        config.valkey_host, config.valkey_port, decode_responses=True
    )

# In-memory fallback used when Valkey is not configured
_memory_state: dict[str, str] = {}

LAST_POLL_KEY = "LoreSight:last_poll"
SEEN_KEY_PREFIX = "LoreSight:seen:"
# Messages are remembered longer than any polling window can reach back
SEEN_TTL = 7 * 86400


def heartbeat(key="process_heartbeat_LoreSight") -> None:
    """Sends a heartbeat in the Valkey datastore."""
    if valkey_client is None:
        return
    try:
        valkey_client.set(
            key,
            time.time(),
            ex=config.expiration_period,
        )
    except Exception as e:
        print(f"Heartbeat error: {e}")
        raise  # Propagate the error to stop the process


def log(level="warning", message="", key="process_logs_LoreSight") -> None:
    """Reports an error or warning in the Valkey datastore."""
    if valkey_client is None:
        return
    timestamp = time.time()
    log_entry = {"timestamp": timestamp, "level": level, "message": message}
    try:
        # Add the log entry to a list, so multiple messages are preserved
        valkey_client.rpush(key, str(log_entry))
        valkey_client.expire(key, 86400)  # Expire after 24 hours
    except Exception as e:
        print(f"Error reporting failure: {e}")
        raise


def get_last_poll() -> float | None:
    """Returns the time (epoch) of the last successful poll, if any."""
    if valkey_client is None:
        value = _memory_state.get(LAST_POLL_KEY)
    else:
        value = valkey_client.get(LAST_POLL_KEY)
    return float(value) if value else None


def set_last_poll(timestamp: float) -> None:
    """Stores the time (epoch) of the last successful poll."""
    if valkey_client is None:
        _memory_state[LAST_POLL_KEY] = str(timestamp)
    else:
        valkey_client.set(LAST_POLL_KEY, timestamp)


def is_seen(msgid: str) -> bool:
    """Tells if a message was already processed."""
    key = SEEN_KEY_PREFIX + msgid
    if valkey_client is None:
        return key in _memory_state
    return bool(valkey_client.exists(key))


def mark_seen(msgid: str) -> None:
    """Remembers that a message was processed."""
    key = SEEN_KEY_PREFIX + msgid
    if valkey_client is None:
        _memory_state[key] = "1"
    else:
        valkey_client.set(key, 1, ex=SEEN_TTL)
