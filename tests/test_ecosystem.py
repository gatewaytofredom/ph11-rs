"""Layer 5+: Ecosystem edge cases discovered during shadow integration."""

from __future__ import annotations

import ph11
import pytest
from ph11._connection import DEFAULT_MAX_INCOMPLETE_EVENT_SIZE


def test_bytearray_and_memoryview_inputs() -> None:
    conn = ph11.Connection(ph11.SERVER)
    conn.receive_data(bytearray(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
    req = conn.next_event()
    assert isinstance(req, ph11.Request)
    assert req.target == b"/"

    mv = memoryview(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    client = ph11.Connection(ph11.CLIENT)
    client.send(ph11.Request(method="GET", target="/", headers=[("Host", "example.com")]))
    client.send(ph11.EndOfMessage())
    client.receive_data(mv)
    resp = client.next_event()
    assert isinstance(resp, ph11.Response)
    assert resp.status_code == 200


def test_uvicorn_connection_constant_export() -> None:
    # Discovered in Kludex/uvicorn: `from h11._connection import DEFAULT_MAX_INCOMPLETE_EVENT_SIZE`
    assert DEFAULT_MAX_INCOMPLETE_EVENT_SIZE == 16 * 1024


def test_httpcore_illegal_header_value_repr() -> None:
    # Discovered in encode/httpcore: expects Python bytes repr in LocalProtocolError message
    with pytest.raises(ph11.LocalProtocolError) as exc_info:
        ph11.Request(method="GET", target="/", headers=[("Host", "\0")])
    assert str(exc_info.value) == "Illegal header value b'\\x00'"
