"""Head-to-head microbenchmarks: ph11 vs h11."""

from __future__ import annotations

import statistics
import time
from typing import Any, Callable

import ph11

try:
    import h11
except ImportError:  # pragma: no cover
    h11 = None  # type: ignore[assignment]


SMALL_REQ = b"GET /api/v1/items HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench/1.0\r\nAccept: */*\r\n\r\n"

MEDIUM_REQ = (
    b"POST /api/v1/chat/completions HTTP/1.1\r\n"
    b"Host: api.example.com\r\n"
    b"Authorization: Bearer sk-1234567890abcdef1234567890abcdef\r\n"
    b"Content-Type: application/json\r\n"
    b"Accept: application/json\r\n"
    b"User-Agent: httpx/0.28.0\r\n"
    b"X-Request-Id: 550e8400-e29b-41d4-a716-446655440000\r\n"
    b"X-Trace-Id: abcdef0123456789abcdef0123456789\r\n"
    b"Content-Length: 256\r\n\r\n"
    + b"x" * 256
)

LARGE_CHUNKED_RESP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/json\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Server: uvicorn\r\n"
    b"X-Custom-Header: value-1234567890\r\n\r\n"
    + (b"400\r\n" + b"a" * 1024 + b"\r\n") * 16
    + b"0\r\n\r\n"
)


def bench(fn: Callable[[], None], iters: int, runs: int = 3) -> float:
    fn()
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        for _ in range(iters):
            fn()
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1e6 / iters)
    return statistics.median(times)


def run_server_parse_send(mod: Any, raw: bytes) -> None:
    conn = mod.Connection(mod.SERVER)
    conn.receive_data(raw)
    while True:
        ev = conn.next_event()
        if ev is mod.NEED_DATA or ev is mod.PAUSED or type(ev).__name__ == "EndOfMessage":
            break
    conn.send(mod.Response(status_code=200, headers=[("Content-Length", "2"), ("Content-Type", "text/plain")]))
    conn.send(mod.Data(data=b"ok"))
    conn.send(mod.EndOfMessage())


def run_client_chunked(mod: Any, raw_resp: bytes) -> None:
    conn = mod.Connection(mod.CLIENT)
    conn.send(mod.Request(method="GET", target="/stream", headers=[("Host", "example.com")]))
    conn.send(mod.EndOfMessage())
    conn.receive_data(raw_resp)
    while True:
        ev = conn.next_event()
        if ev is mod.NEED_DATA or ev is mod.PAUSED or type(ev).__name__ == "EndOfMessage":
            break


def main() -> None:
    workloads = [
        ("Small Request (parse+send)", 10_000, lambda m: run_server_parse_send(m, SMALL_REQ)),
        ("Medium Request (8 hdrs+256B)", 5_000, lambda m: run_server_parse_send(m, MEDIUM_REQ)),
        ("Large Chunked Resp (16 KiB)", 2_000, lambda m: run_client_chunked(m, LARGE_CHUNKED_RESP)),
    ]
    print(f"{'Workload':30s} | {'h11 (us)':>10s} | {'ph11 (us)':>10s} | {'Speedup':>8s}")
    print("-" * 68)
    for name, iters, fn in workloads:
        p_us = bench(lambda: fn(ph11), iters)
        if h11 is not None:
            h_us = bench(lambda: fn(h11), iters)
            speedup = f"{h_us / p_us:.2f}x"
            h_str = f"{h_us:10.2f}"
        else:
            speedup = "N/A"
            h_str = "N/A"
        print(f"{name:30s} | {h_str:>10s} | {p_us:10.2f} | {speedup:>8s}")


if __name__ == "__main__":
    main()
