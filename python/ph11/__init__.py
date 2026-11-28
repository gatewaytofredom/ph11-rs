"""Fast drop-in replacement for h11 HTTP/1.1 protocol parser."""

from __future__ import annotations

from ph11._exceptions import LocalProtocolError, ProtocolError, RemoteProtocolError
from ph11._ph11 import (
    Connection,
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    Headers,
    InformationalResponse,
    Request,
    Response,
    normalize_and_validate,
)
from ph11._sentinels import (
    CLIENT,
    CLOSED,
    DONE,
    ERROR,
    IDLE,
    MIGHT_SWITCH_PROTOCOL,
    MUST_CLOSE,
    NEED_DATA,
    PAUSED,
    SEND_BODY,
    SEND_RESPONSE,
    SERVER,
    SWITCHED_PROTOCOL,
)

__version__ = "0.1.0"
PRODUCT_ID = "python-ph11/" + __version__

__all__ = (
    "Connection",
    "NEED_DATA",
    "PAUSED",
    "ConnectionClosed",
    "Data",
    "EndOfMessage",
    "Event",
    "InformationalResponse",
    "Request",
    "Response",
    "CLIENT",
    "CLOSED",
    "DONE",
    "ERROR",
    "IDLE",
    "MUST_CLOSE",
    "SEND_BODY",
    "SEND_RESPONSE",
    "SERVER",
    "SWITCHED_PROTOCOL",
    "ProtocolError",
    "LocalProtocolError",
    "RemoteProtocolError",
)

# Keep helper exports accessible for drop-in compatibility without polluting __all__
_INTERNAL_EXPORTS = (Headers, MIGHT_SWITCH_PROTOCOL, normalize_and_validate)
