"""Layer 1: Hypothesis differential fuzzing comparing ph11 against h11."""

from __future__ import annotations

from typing import Any

import h11
import ph11
from hypothesis import given, settings
from hypothesis import strategies as st

_TCHAR = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_VCHAR = "".join(chr(c) for c in range(0x21, 0x7F))

method_st = st.text(alphabet=_TCHAR, min_size=1, max_size=12)
target_st = st.text(alphabet=_VCHAR, min_size=1, max_size=48).map(lambda s: "/" + s.lstrip("/"))
header_name_st = st.text(alphabet=_TCHAR, min_size=1, max_size=24).filter(
    lambda s: s.lower() not in ("host", "content-length", "transfer-encoding", "connection")
)
header_val_st = st.text(alphabet=st.characters(min_codepoint=0x21, max_codepoint=0x7E), min_size=0, max_size=48)
headers_st = st.lists(st.tuples(header_name_st, header_val_st), min_size=0, max_size=12)
body_st = st.binary(min_size=0, max_size=4096)


def _drain_events(conn: Any) -> list[Any]:
    events: list[Any] = []
    while True:
        ev = conn.next_event()
        if ev is h11.NEED_DATA or ev is ph11.NEED_DATA:
            break
        if ev is h11.PAUSED or ev is ph11.PAUSED:
            break
        events.append(ev)
        if type(ev).__name__ == "ConnectionClosed":
            break
    return events


@settings(max_examples=100, deadline=None)
@given(
    method=method_st,
    target=target_st,
    headers=headers_st,
    body=body_st,
    split_points=st.lists(st.integers(min_value=1, max_value=64), min_size=1, max_size=16),
)
def test_differential_request_response_cycle(
    method: str,
    target: str,
    headers: list[tuple[str, str]],
    body: bytes,
    split_points: list[int],
) -> None:
    req_headers = [("Host", "example.com"), *headers]
    if body:
        req_headers.append(("Content-Length", str(len(body))))

    h_client = h11.Connection(h11.CLIENT)
    p_client = ph11.Connection(ph11.CLIENT)

    h_req = h11.Request(method=method, target=target, headers=req_headers)
    p_req = ph11.Request(method=method, target=target, headers=req_headers)

    h_wire = h_client.send(h_req)
    p_wire = p_client.send(p_req)
    assert h_wire == p_wire

    if body:
        h_wire += h_client.send(h11.Data(data=body))
        p_wire += p_client.send(ph11.Data(data=body))
    h_wire += h_client.send(h11.EndOfMessage())
    p_wire += p_client.send(ph11.EndOfMessage())
    assert h_wire == p_wire

    # Feed wire bytes in arbitrary chunks to both servers
    h_server = h11.Connection(h11.SERVER)
    p_server = ph11.Connection(ph11.SERVER)

    h_events: list[Any] = []
    p_events: list[Any] = []
    idx = 0
    step_idx = 0
    while idx < len(h_wire):
        step = split_points[step_idx % len(split_points)]
        step_idx += 1
        chunk = h_wire[idx : idx + step]
        idx += step
        h_server.receive_data(chunk)
        p_server.receive_data(chunk)
        h_events.extend(_drain_events(h_server))
        p_events.extend(_drain_events(p_server))

    assert len(h_events) == len(p_events)
    assert type(h_events[0]).__name__ == "Request"
    assert type(p_events[0]).__name__ == "Request"
    assert h_events[0].method == p_events[0].method
    assert h_events[0].target == p_events[0].target
    assert list(h_events[0].headers) == list(p_events[0].headers)
    assert h_events[0].headers.raw_items() == p_events[0].headers.raw_items()

    h_body = b"".join(bytes(e.data) for e in h_events if type(e).__name__ == "Data")
    p_body = b"".join(bytes(e.data) for e in p_events if type(e).__name__ == "Data")
    assert h_body == p_body == body
    assert type(h_events[-1]).__name__ == "EndOfMessage"
    assert type(p_events[-1]).__name__ == "EndOfMessage"


@settings(max_examples=60, deadline=None)
@given(
    status=st.integers(min_value=200, max_value=599),
    headers=headers_st,
    chunks=st.lists(st.binary(min_size=1, max_size=256), min_size=1, max_size=8),
)
def test_differential_chunked_response(
    status: int,
    headers: list[tuple[str, str]],
    chunks: list[bytes],
) -> None:
    h_client = h11.Connection(h11.CLIENT)
    p_client = ph11.Connection(ph11.CLIENT)
    h_server = h11.Connection(h11.SERVER)
    p_server = ph11.Connection(ph11.SERVER)

    req_wire = h_client.send(h11.Request(method="GET", target="/", headers=[("Host", "example.com")]))
    assert req_wire == p_client.send(ph11.Request(method="GET", target="/", headers=[("Host", "example.com")]))
    h_client.send(h11.EndOfMessage())
    p_client.send(ph11.EndOfMessage())

    h_server.receive_data(req_wire)
    p_server.receive_data(req_wire)
    _drain_events(h_server)
    _drain_events(p_server)

    resp_headers = [*headers, ("Transfer-Encoding", "chunked")]
    h_wire = h_server.send(h11.Response(status_code=status, headers=resp_headers, reason=b"OK"))
    p_wire = p_server.send(ph11.Response(status_code=status, headers=resp_headers, reason=b"OK"))
    for ch in chunks:
        h_wire += h_server.send(h11.Data(data=ch))
        p_wire += p_server.send(ph11.Data(data=ch))
    h_wire += h_server.send(h11.EndOfMessage())
    p_wire += p_server.send(ph11.EndOfMessage())
    assert h_wire == p_wire

    h_client.receive_data(h_wire)
    p_client.receive_data(p_wire)
    h_events = _drain_events(h_client)
    p_events = _drain_events(p_client)

    assert len(h_events) == len(p_events)
    assert h_events[0].status_code == p_events[0].status_code == status
    assert list(h_events[0].headers) == list(p_events[0].headers)
    h_body = b"".join(bytes(e.data) for e in h_events if type(e).__name__ == "Data")
    p_body = b"".join(bytes(e.data) for e in p_events if type(e).__name__ == "Data")
    assert h_body == p_body == b"".join(chunks)
