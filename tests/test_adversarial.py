"""Layer 2: Adversarial, boundary, UTF-8, DoS, and state-machine edge cases."""

from __future__ import annotations

import ph11
import pytest


def test_sentinels_and_exports() -> None:
    for name in ph11.__all__:
        assert hasattr(ph11, name)
    assert type(ph11.NEED_DATA) is ph11.NEED_DATA
    assert type(ph11.PAUSED) is ph11.PAUSED
    assert type(ph11.IDLE) is ph11.IDLE
    assert repr(ph11.NEED_DATA) == "NEED_DATA"
    assert repr(ph11.CLIENT) == "CLIENT"


def test_protocol_error_abstract_and_hints() -> None:
    with pytest.raises(TypeError, match="directly instantiate ProtocolError"):
        ph11.ProtocolError("nope")
    err = ph11.LocalProtocolError("bad", error_status_hint=501)
    assert isinstance(err, ph11.ProtocolError)
    assert err.error_status_hint == 501


def test_invalid_inputs_and_non_ascii_str() -> None:
    with pytest.raises(UnicodeEncodeError):
        ph11.Request(method="GET", target="/café", headers=[("Host", "a.com")])

    with pytest.raises(TypeError):
        ph11.Request(method=123, target="/", headers=[("Host", "a.com")])  # type: ignore[arg-type]

    with pytest.raises(ph11.LocalProtocolError, match="Missing mandatory Host"):
        ph11.Request(method="GET", target="/", headers=[])

    with pytest.raises(ph11.LocalProtocolError, match="Found multiple Host"):
        ph11.Request(method="GET", target="/", headers=[("Host", "a.com"), ("host", "b.com")])

    with pytest.raises(ph11.LocalProtocolError, match="Illegal header name"):
        ph11.Request(method="GET", target="/", headers=[("Host", "a.com"), ("Bad Header", "1")])

    with pytest.raises(ph11.LocalProtocolError, match="Illegal header value"):
        ph11.Request(method="GET", target="/", headers=[("Host", "a.com"), ("X-Nul", "a\x00b")])

    with pytest.raises(ph11.LocalProtocolError, match="Illegal header value"):
        ph11.Request(method="GET", target="/", headers=[("Host", "a.com"), ("X-Cr", "a\rb")])

    with pytest.raises(ph11.LocalProtocolError, match="conflicting Content-Length"):
        ph11.Response(status_code=200, headers=[("Content-Length", "5"), ("Content-Length", "6")])

    with pytest.raises(ph11.LocalProtocolError) as exc_info:
        ph11.Response(status_code=200, headers=[("Transfer-Encoding", "gzip")])
    assert exc_info.value.error_status_hint == 501


def test_dos_max_incomplete_event_size() -> None:
    conn = ph11.Connection(ph11.SERVER, max_incomplete_event_size=64)
    conn.receive_data(b"GET /" + b"a" * 100 + b" HTTP/1.1\r\n")
    with pytest.raises(ph11.RemoteProtocolError) as exc_info:
        conn.next_event()
    assert exc_info.value.error_status_hint == 431
    assert conn.their_state is ph11.ERROR


def test_tls_handshake_early_reject() -> None:
    conn = ph11.Connection(ph11.SERVER)
    conn.receive_data(b"\x16\x03\x01\x00\x20")
    with pytest.raises(ph11.RemoteProtocolError):
        conn.next_event()


def test_obsolete_line_folding_and_keepalive_reuse() -> None:
    conn = ph11.Connection(ph11.SERVER)
    raw = (
        b"GET /hello HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"X-Folded: first\r\n"
        b"   second\r\n"
        b"\r\n"
        b"GET /next HTTP/1.1\r\n"
        b"Host: example.com\r\n\r\n"
    )
    conn.receive_data(raw)
    req1 = conn.next_event()
    assert isinstance(req1, ph11.Request)
    assert isinstance(req1, ph11.Event)
    assert dict(req1.headers)[b"x-folded"] == b"first second"
    eom1 = conn.next_event()
    assert isinstance(eom1, ph11.EndOfMessage)
    assert conn.next_event() is ph11.PAUSED

    conn.send(ph11.Response(status_code=200, headers=[("Content-Length", "0")]))
    conn.send(ph11.EndOfMessage())
    conn.start_next_cycle()

    req2 = conn.next_event()
    assert isinstance(req2, ph11.Request)
    assert req2.target == b"/next"


def test_upgrade_switching_protocols() -> None:
    client = ph11.Connection(ph11.CLIENT)
    server = ph11.Connection(ph11.SERVER)

    wire = client.send(
        ph11.Request(
            method="GET",
            target="/ws",
            headers=[("Host", "example.com"), ("Connection", "Upgrade"), ("Upgrade", "websocket")],
        )
    )
    wire += client.send(ph11.EndOfMessage())
    assert client.our_state is ph11.MIGHT_SWITCH_PROTOCOL

    server.receive_data(wire)
    assert isinstance(server.next_event(), ph11.Request)
    assert isinstance(server.next_event(), ph11.EndOfMessage)

    resp_wire = server.send(
        ph11.InformationalResponse(
            status_code=101,
            headers=[("Connection", "Upgrade"), ("Upgrade", "websocket")],
        )
    )
    assert server.our_state is ph11.SWITCHED_PROTOCOL

    client.receive_data(resp_wire + b"EXTRA_WS_BYTES")
    info = client.next_event()
    assert isinstance(info, ph11.InformationalResponse)
    assert client.their_state is ph11.SWITCHED_PROTOCOL
    assert client.our_state is ph11.SWITCHED_PROTOCOL
    assert client.trailing_data == (b"EXTRA_WS_BYTES", False)


def test_receive_after_close_raises_runtime_error() -> None:
    conn = ph11.Connection(ph11.SERVER)
    conn.receive_data(b"")
    with pytest.raises(RuntimeError):
        conn.receive_data(b"more")
