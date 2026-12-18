"""Local read-only broker: configured port, and a refused connection in the log."""

from __future__ import annotations

import json
import logging
import socket
import threading
import unittest
import urllib.error
import urllib.request

import numpy as np
from arkhe_runtime.broker_service import (
    bind_service,
    probe,
)
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.orchestrator import AgenticCognitiveCycle


class BrokerServiceTests(unittest.TestCase):
    def test_health_uses_the_bound_port_and_a_wrong_port_is_logged(self):
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        log = logging.getLogger("arkhe.broker")
        log.setLevel(logging.INFO)
        log.addHandler(handler)
        cycle = AgenticCognitiveCycle(body=SimulatedBody())
        before = cycle.projector.W1.copy()
        service = bind_service(0, cycle=cycle)
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{service.port}/health", timeout=2
            ) as response:
                health = json.load(response)
            self.assertEqual(health["port"], service.port)
            self.assertEqual(health["mode"], "read-only")
            self.assertEqual(probe("127.0.0.1", service.port), "connected")
            other = _unbound_port()
            self.assertEqual(probe("127.0.0.1", other), "failed")
            request = urllib.request.Request(
                f"http://127.0.0.1:{service.port}/telemetry",
                data=b"{}",
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(request, timeout=2)
            self.assertEqual(raised.exception.code, 405)
            raised.exception.close()
            text = "\n".join(records)
            self.assertIn(f"listening host=127.0.0.1 port={service.port}", text)
            self.assertIn(f"probe failed host=127.0.0.1 port={other}", text)
            lowered = text.lower()
            self.assertTrue(
                "connection refused" in lowered or "timed out" in lowered,
                f"Expected socket refusal or timeout in probe log, got: {text}",
            )
            self.assertTrue(np.array_equal(before, cycle.projector.W1))
        finally:
            service.shutdown()
            thread.join(timeout=2)
            service.server_close()
            log.removeHandler(handler)

    def test_probe_logs_timeout_error(self):
        records: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        log = logging.getLogger("arkhe.broker")
        log.setLevel(logging.INFO)
        log.addHandler(handler)
        original_create_connection = socket.create_connection

        def _raise_timeout(*args, **kwargs):
            raise TimeoutError("timed out")

        socket.create_connection = _raise_timeout
        try:
            self.assertEqual(probe("127.0.0.1", 65000, timeout=0.01), "failed")
            text = "\n".join(records)
            self.assertIn("probe failed host=127.0.0.1 port=65000", text)
            self.assertIn("timed out", text)
        finally:
            socket.create_connection = original_create_connection
            log.removeHandler(handler)

    def test_advisory_goal_override_requires_valid_bearer_token(self):
        cycle = AgenticCognitiveCycle(body=SimulatedBody())
        service = bind_service(0, cycle=cycle, goal_token="local-secret-token")
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{service.port}/v1/advisory?goal=COMPETENCE"
            with urllib.request.urlopen(url, timeout=2) as response:
                unauth = json.load(response)
            self.assertEqual(unauth["goal"], "VIABILITY")

            bad_req = urllib.request.Request(url, headers={"Authorization": "Bearer wrong-token"})
            with urllib.request.urlopen(bad_req, timeout=2) as response:
                bad_auth = json.load(response)
            self.assertEqual(bad_auth["goal"], "VIABILITY")

            good_req = urllib.request.Request(
                url, headers={"Authorization": "Bearer local-secret-token"}
            )
            with urllib.request.urlopen(good_req, timeout=2) as response:
                good_auth = json.load(response)
            self.assertEqual(good_auth["goal"], "COMPETENCE")

            crit_url = (
                f"http://127.0.0.1:{service.port}/v1/advisory"
                "?cpu_usage=96&network_latency=450&active_connections=950&memory_usage=90&goal=COMPETENCE"
            )
            crit_req = urllib.request.Request(
                crit_url, headers={"Authorization": "Bearer local-secret-token"}
            )
            with urllib.request.urlopen(crit_req, timeout=2) as response:
                crit_auth = json.load(response)
            self.assertEqual(crit_auth["anchor"], "CRITICAL_STRESS")
            self.assertEqual(crit_auth["goal"], "VIABILITY")
        finally:
            service.shutdown()
            thread.join(timeout=2)
            service.server_close()


def _unbound_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


if __name__ == "__main__":
    unittest.main()
