# SPDX-License-Identifier: Apache-2.0
"""ACR regression: python3 -I -B ap203/test_offset.py.

No cluster, Pod, network or collector. Exchange ordering and fault tests use
software fixtures. Historical checks consume the actual published intervals.
Only the time origins needed to feed the driver's stamp API are artificial.
"""
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import unittest
from unittest.mock import patch


def load_driver():
    path = Path(__file__).resolve().with_name("run.py")
    spec = importlib.util.spec_from_file_location("ap203_offset_under_test", path)
    driver = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"ROLE": "witness", "POD_UID": "fixture-only"}, clear=True):
        spec.loader.exec_module(driver)
    return driver


driver = load_driver()
LIMIT = 5_000_000


def rows_for(intervals):
    """Use distinct monotonic domains, integer ns and a strictly positive RTT."""
    rows = []
    for i, (low, high) in enumerate(intervals):
        mono = 10**10 + 50_000_000 * i
        utc = 1_800_000_000_000_000_000 + mono
        remote = 900_000_000_000 + mono + high
        delay = high - low
        rows.append([[mono, utc, mono + 1],
                     [remote, utc + high, remote + 1],
                     [mono + delay, utc + delay, mono + delay + 1]])
    return rows


def envelope(low, high):
    # The first exchange supplies the lower bound and the last the upper.
    # No single exchange determines the intersection. RTTs are out of order.
    jitter = [8, 1, 7, 2, 9, 6, 3, 5, 10, 4, 11, 0]
    return rows_for([(low - i * 7_000, high + n * 13_000) for i, n in enumerate(jitter)])


class Wire:
    """One HTTPConnection object per exchange. An interrupted series stays interrupted."""

    def __init__(self, case, rows, fault=None, position=5):
        self.case, self.rows = case, rows
        self.fault, self.position = fault, position
        self.created, self.stamps = 0, 0
        self.events = []

    def connection(self, host, port, timeout):
        self.case.assertEqual((host, port, timeout), ("az-log.trg-q1.svc", 8079, 6))
        i = self.created
        self.created += 1
        self.case.assertLess(i, 12, "extra connection")
        fault = self.fault if i == self.position else None
        check = self.case
        events = self.events
        remote = self.rows[i][1]
        data = json.dumps({"stamp": remote}).encode()
        if fault == "empty":
            data = b""
        elif fault == "missing":
            data = b"{}"
        elif fault == "syntax":
            data = b"{"
        elif fault == "boolean":
            data = b'{"stamp":[1,true,2]}'
        elif fault == "backwards":
            data = b'{"stamp":[2,1,1]}'
        elif fault == "extra":
            data = b'{"stamp":[1,1,2],"extra":true}'

        class Response:
            status = 503 if fault == "http" else 200
            will_close = fault == "closing"

            def getheader(self, name, default=None):
                check.assertEqual(name.lower(), "content-length")
                if fault == "no_length":
                    return default
                if fault == "short":
                    return str(len(data) + 1)
                return "16385" if fault == "oversize" else str(len(data))

            def read(self, amt=None):
                events.append((i, "read"))
                if fault == "read":
                    raise TimeoutError("read")
                return data if amt is None else data[:amt]

        class Connection:
            auto_open = 1
            sock = None

            def connect(self):
                events.append((i, "connect"))
                if fault == "connect":
                    raise TimeoutError("connect")
                self.sock = object()

            def request(self, method, path, body=None, headers=None):
                check.assertIsNotNone(self.sock)
                check.assertEqual(self.auto_open, 0, "implicit reconnect enabled")
                check.assertEqual((method, path, body), ("GET", "/clock", None))
                check.assertEqual(headers, {"X-Actor": "witness", "X-UID": "fixture-only",
                                            "Connection": "keep-alive"})
                events.append((i, "send"))
                if fault == "send":
                    raise BrokenPipeError("send")

            def getresponse(self):
                events.append((i, "headers"))
                if fault == "absent":
                    raise http.client.RemoteDisconnected("no response")
                return Response()

            def close(self):
                events.append((i, "close"))
                self.sock = None

        return Connection()

    def stamp(self):
        i, side = divmod(self.stamps, 2)
        self.stamps += 1
        self.events.append((i, "right" if side else "left"))
        return self.rows[i][2 * side].copy()

    def sleep(self, seconds):
        self.case.assertEqual(seconds, 0.025)
        self.events.append((self.created - 1, "sleep"))

    def run(self):
        # Even an accidental fallback to the stdlib socket API must fail locally.
        with patch.object(http.client, "HTTPConnection", self.connection), \
             patch.object(socket, "getaddrinfo", side_effect=AssertionError("real DNS")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("real TCP")), \
             patch.object(driver, "stamp", self.stamp), patch.object(driver.time, "sleep", self.sleep):
            return driver.offset_rows()


class OffsetTests(unittest.TestCase):
    def test_exact_wire_order_and_raw_rows(self):
        original = envelope(-150_000, 310_000)
        wire = Wire(self, original)
        result = wire.run()
        self.assertEqual(result, original)
        self.assertEqual((wire.created, wire.stamps), (12, 24))
        self.assertEqual(wire.events, [(i, step) for i in range(12)
                         for step in ("connect", "left", "send", "headers", "read",
                                      "right", "close", "sleep")])
        self.assertEqual(driver.offset_bounds(result), [-150_000, 310_000])
        self.assertEqual(result, original)

    def test_stdlib_keep_alive_response_without_network(self):
        # Real http.client parsing of the handler's HTTP/1.0 wire format. The
        # time and socket, including response bytes, remain deterministic fixtures.
        rows = envelope(-150_000, 310_000)
        wire = Wire(self, rows)
        trace = []

        def connect(address, timeout, *args, **kwargs):
            self.assertEqual(address, ("az-log.trg-q1.svc", 8079))
            self.assertEqual(timeout, 6)
            i = len(trace)
            self.assertLess(i, 12)
            body = json.dumps({"stamp": rows[i][1]}).encode()
            response = (b"HTTP/1.0 200 OK\r\nContent-Length: " + str(len(body)).encode()
                        + b"\r\nConnection: keep-alive\r\n\r\n" + body)
            record = []
            trace.append(record)

            class Socket:
                def setsockopt(self, *args):
                    pass

                def sendall(self, raw):
                    record.append(bytes(raw).split(b"\r\n", 1)[0])

                def makefile(self, mode, *args, **kwargs):
                    return io.BytesIO(response)

                def close(self):
                    record.append(b"closed")

            return Socket()

        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("real DNS")), \
             patch.object(socket, "create_connection", connect), \
             patch.object(driver, "stamp", wire.stamp), patch.object(driver.time, "sleep", wire.sleep):
            self.assertEqual(driver.offset_rows(), rows)
        self.assertEqual(trace, [[b"GET /clock HTTP/1.1", b"closed"]] * 12)

    def test_failures_are_terminal_no_retry(self):
        cases = {"connect": TimeoutError, "send": BrokenPipeError, "absent": http.client.RemoteDisconnected,
                 "read": TimeoutError, "http": ValueError, "closing": ValueError,
                 "empty": ValueError, "missing": ValueError, "syntax": ValueError,
                 "boolean": ValueError, "no_length": ValueError, "oversize": ValueError,
                 "extra": ValueError, "short": ValueError, "backwards": ValueError}
        for fault, expected in cases.items():
            for i in (0, 5, 11):
                with self.subTest(fault=fault, exchange=i):
                    wire = Wire(self, envelope(-150_000, 310_000), fault, i)
                    with self.assertRaises(expected):
                        wire.run()
                    self.assertEqual(wire.created, i + 1)
                    self.assertEqual([n for n, op in wire.events if op == "close"], list(range(i + 1)))
                    self.assertNotIn((i, "sleep"), wire.events)
                    if fault == "connect":
                        self.assertNotIn((i, "left"), wire.events)

    def test_ap202_published_intervals(self):
        path = Path(__file__).resolve().parents[1] / "runs/ap202-20261230/clock.json"
        report = json.loads(path.read_bytes())
        self.assertEqual(report["run_id"], "ap202")
        self.assertEqual(report["sha"], "f24daff5389a00141359452044ba506025aa3e912f3a9a82b2d0662c6caf7e0b")
        self.assertEqual(report["clock"], "REFUSED")
        self.assertIs(report["attempted"], False)
        expected = {"client": [-138_270, 6_102_296], "target": [925_641, 2_314_892],
                    "witness": [918_249, 3_147_612]}
        for role, bounds in expected.items():
            with self.subTest(role=role):
                group = report["controls"][role]
                intervals = group["offsets_ns"]
                self.assertEqual(len(intervals), 12)
                self.assertTrue(all(len(p) == 2 and all(type(v) is int for v in p)
                                    and p[0] < p[1] for p in intervals))
                self.assertEqual([max(p[0] for p in intervals), min(p[1] for p in intervals)], bounds)
                self.assertEqual(group["intersection_ns"], bounds)
                # The public evidence supplies differences, not absolute timestamps.
                # Preserve both endpoints of every original interval in source order.
                rows = rows_for(intervals)
                self.assertEqual([[q[1] - r[1], q[1] - l[1]] for l, q, r in rows], intervals)
                if role == "client":
                    self.assertIs(group["accepted"], False)
                    with self.assertRaisesRegex(ValueError, "^clock_offset$"):
                        driver.offset_bounds(rows)
                else:
                    self.assertIs(group["accepted"], True)
                    self.assertEqual(driver.offset_bounds(rows), bounds)

    def test_five_milliseconds_inclusive_on_both_sides(self):
        self.assertEqual(driver.offset_bounds(envelope(-LIMIT, LIMIT)), [-LIMIT, LIMIT])
        for low, high in ((-LIMIT - 1, LIMIT), (-LIMIT, LIMIT + 1)):
            with self.subTest(low=low, high=high):
                with self.assertRaisesRegex(ValueError, "^clock_offset$"):
                    driver.offset_bounds(envelope(low, high))

    def test_population_and_order(self):
        rows = envelope(-150_000, 310_000)
        for incomplete in (rows[:-1], rows + rows[:1]):
            with self.assertRaisesRegex(ValueError, "^clock_probes$"):
                driver.offset_bounds(incomplete)
        rows[6][0][2] = rows[6][2][0]
        with self.assertRaisesRegex(ValueError, "^clock_offset$"):
            driver.offset_bounds(rows)

    def test_no_outlier_selection(self):
        for i in range(12):
            with self.subTest(exchange=i):
                intervals = [(-100_000, 100_000)] * 12
                intervals[i] = (101_000, 650_000)
                with self.assertRaisesRegex(ValueError, "^clock_offset$"):
                    driver.offset_bounds(rows_for(intervals))


if __name__ == "__main__":
    unittest.main()
