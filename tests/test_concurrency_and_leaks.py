"""Layer 4 & 5: 8-thread concurrency hammer test and 20k-iter tracemalloc leak check."""

from __future__ import annotations

import threading
import tracemalloc

import ph11

_SAMPLE_REQ = (
    b"POST /submit HTTP/1.1\r\n"
    b"Host: api.example.com\r\n"
    b"User-Agent: ph11-test/1.0\r\n"
    b"Content-Length: 13\r\n"
    b"Accept: application/json\r\n\r\n"
    b'{"ok": true}\n'
)


def _run_one_cycle() -> None:
    server = ph11.Connection(ph11.SERVER)
    server.receive_data(_SAMPLE_REQ)
    req = server.next_event()
    assert isinstance(req, ph11.Request)
    data = server.next_event()
    assert isinstance(data, ph11.Data)
    eom = server.next_event()
    assert isinstance(eom, ph11.EndOfMessage)
    wire = server.send(ph11.Response(status_code=200, headers=[("Content-Length", "2")]))
    wire += server.send(ph11.Data(data=b"ok"))
    wire += server.send(ph11.EndOfMessage())
    assert wire.startswith(b"HTTP/1.1 200")


def test_8_thread_concurrency_hammer() -> None:
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(500):
                _run_one_cycle()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_20k_iter_tracemalloc_no_leak() -> None:
    for _ in range(500):
        _run_one_cycle()

    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()
    for _ in range(20_000):
        _run_one_cycle()
    snap_after = tracemalloc.take_snapshot()
    tracemalloc.stop()

    total_diff = sum(stat.size_diff for stat in snap_after.compare_to(snap_before, "lineno"))
    # Allow small Python/allocator variance (< 256 KiB across 20,000 full HTTP cycles)
    assert total_diff < 256 * 1024, f"Memory grew by {total_diff} bytes over 20k iterations"
