"""
Structured event logging for the honeypot.

Every event is written as a single JSON object per line (JSON Lines). This
format is the contract between the honeypot and the SIEM: the SIEM collector
tails this file and relies on the core fields below always being present.

Core fields (on every event):
    timestamp   ISO 8601, UTC, millisecond precision
    event_type  one of the EVENT_* constants below
    sensor      name of the honeypot instance that produced the event
    protocol    "ssh", "telnet", "http", ...
    session_id  random id that ties together all events of one connection
    src_ip      attacker address
    src_port    attacker source port
    dst_port    honeypot port that was hit

Event-specific fields (username, password, command, ...) are added alongside.
"""

import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

# Event types
EVENT_CONNECT = "connection.open"
EVENT_DISCONNECT = "connection.close"
EVENT_LOGIN_FAILED = "auth.failed"
EVENT_LOGIN_SUCCESS = "auth.success"
EVENT_COMMAND = "command.input"
EVENT_CLIENT_VERSION = "client.version"

CORE_FIELDS = frozenset({
    "timestamp", "event_type", "sensor", "protocol",
    "session_id", "src_ip", "src_port", "dst_port",
})

# Attacker-controlled strings are capped so a single oversized payload
# cannot fill the disk.
MAX_FIELD_LENGTH = 1024


def new_session_id():
    """Return a short random id for a new connection."""
    return secrets.token_hex(6)


def _truncate(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str) and len(value) > MAX_FIELD_LENGTH:
        return value[:MAX_FIELD_LENGTH] + "...[truncated]"
    return value


class EventLogger:
    """Thread-safe JSON Lines writer for honeypot events."""

    def __init__(self, log_path, sensor="honeypot-01", echo=False):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.sensor = sensor
        self.echo = echo
        self._lock = threading.Lock()

    def log(self, event_type, *, protocol, session_id, src_ip, src_port,
            dst_port, **fields):
        """Write one event. Extra keyword arguments become event fields."""
        clashes = CORE_FIELDS.intersection(fields)
        if clashes:
            raise ValueError(f"Event fields cannot override core fields: {sorted(clashes)}")

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event_type": event_type,
            "sensor": self.sensor,
            "protocol": protocol,
            "session_id": session_id,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_port": dst_port,
        }
        event.update({key: _truncate(value) for key, value in fields.items()})

        # ensure_ascii escapes any non-ASCII attacker input (\uXXXX), so the
        # line is safe to print on any console and still round-trips exactly.
        line = json.dumps(event, ensure_ascii=True)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        if self.echo:
            print(line, flush=True)
        return event
