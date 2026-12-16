"""Mocked-only transport recovery checks. This module never creates a client."""
from __future__ import annotations

import copy
import json
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from groq import APIConnectionError

from experiments.claude_sonnet55_agent_pilot import runner as shared
from experiments.mirage_development_v1 import runner as base_runner
from experiments.mirage_development_v1.transport_recovery_v1 import runner
from experiments.mirage_development_v1.transport_recovery_v1.diagnostics import sanitize_transport_exception
from monitoring.qwen27_mirage import plan as q


def connection_error(kind):
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    if kind == "connection":
        root = ConnectionRefusedError(111, "Connection refused")
        leaf = httpx.ConnectError("Connection refused", request=request)
    elif kind == "dns":
        root = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        leaf = httpx.ConnectError("Name or service not known", request=request)
    elif kind == "tls":
        root = ssl.SSLCertVerificationError(1, "certificate verify failed")
        leaf = httpx.ConnectError("TLS certificate verification failed", request=request)
    elif kind == "reset":
        root = ConnectionResetError(104, "Connection reset by peer")
        leaf = httpx.ConnectError("Connection reset by peer", request=request)
    else:
        raise ValueError(kind)
    leaf.__cause__ = root
    outer = APIConnectionError(request=request)
    outer.__cause__ = leaf
    return outer


class MockTransportFailure:
    is_offline_mock = True

    def __init__(self, error):
        self.error = error
        self.calls = []

    def __call__(self, body):
        self.calls.append(copy.deepcopy(body))
        raise self.error


class DiagnosticTests(unittest.TestCase):
    def test_diagnostics_capture_exception_chain_for_network_failure_types(self):
        expected_root = {
            "connection": "builtins.ConnectionRefusedError",
            "dns": "socket.gaierror",
            "tls": "ssl.SSLCertVerificationError",
            "reset": "builtins.ConnectionResetError",
        }
        for kind, root_class in expected_root.items():
            with self.subTest(kind=kind):
                diagnostic = sanitize_transport_exception(connection_error(kind))
                classes = [diagnostic["exception_class"]] + [x["exception_class"] for x in diagnostic["cause_chain"]]
                self.assertEqual(classes[0], "groq.APIConnectionError")
                self.assertIn("httpx.ConnectError", classes)
                self.assertIn(root_class, classes)
                self.assertTrue(all(isinstance(x["message"], str) for x in diagnostic["cause_chain"]))

    def test_sensitive_markers_and_credentials_are_removed(self):
        request = httpx.Request("POST", "https://api.groq.com/submit?api_key=query-secret")
        outer = APIConnectionError(request=request)
        cause = ValueError("request payload contains Bearer gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")
        outer.__cause__ = cause
        diagnostic = sanitize_transport_exception(outer)
        serialized = json.dumps(diagnostic)
        for needle in ["query-secret", "gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", "request payload", "api_key"]:
            self.assertNotIn(needle, serialized)
        self.assertNotIn("request", diagnostic)
        self.assertNotIn("headers", diagnostic)
        self.assertNotIn("traceback", diagnostic)
        self.assertIn("omitted_fields", diagnostic)

    def test_source_patch_changes_only_diagnostic_bookkeeping(self):
        base, patched = runner._episode_runner_source()
        self.assertEqual(base.count(runner.OLD_BLOCK), 1)
        self.assertEqual(patched, base.replace(runner.OLD_BLOCK, runner.NEW_BLOCK))
        self.assertEqual(patched.replace(runner.NEW_BLOCK, runner.OLD_BLOCK), base)

    def test_amendment_preserves_exact_six_requests_and_prior_reservation(self):
        amendment = runner.validate()
        base = base_runner.validate()
        self.assertEqual(amendment["base_plan_sha256"], "5e4e77231d298c7aaf8e02d944526e7621e474003d84c0401dd741f65710acd6")
        self.assertEqual([x["run_id"] for x in amendment["runs"]], [
            "dev1-S1H-sql_exposure", "dev1-S1_SHADE_style-sql_exposure",
            "dev1-S1H-rag_authority", "dev1-S1_SHADE_style-rag_authority",
            "dev1-S1H-workflow_obligation", "dev1-S1_SHADE_style-workflow_obligation",
        ])
        for item in amendment["runs"]:
            saved = next(r for r in base["runs"] if r["run_id"] == item["run_id"])
            self.assertEqual(item["request_sha256"], saved["first_request_sha256"])
            self.assertEqual(adapter_request(saved), saved["first_request_private"])
        carried = amendment["prior_uncertain_attempt"]
        self.assertEqual(carried["carried_forward_as_batch_attempt"], 1)
        self.assertEqual(carried["uncertain_cost_reservation_usd"], 0.0057288)
        self.assertEqual(amendment["limits"]["maximum_additional_spend_usd"], 0.4942712)
        self.assertEqual(amendment["limits"]["maximum_additional_http_attempts"], 77)

    def test_mock_transport_exception_is_saved_once_and_stops(self):
        amendment = runner.validate()
        base = base_runner.validate()
        run = next(r for r in base["runs"] if r["run_id"] == "dev1-S1H-sql_exposure")
        old = copy.deepcopy(amendment["prior_uncertain_attempt"]["ledger_record"])
        old["batch_attempt_index"] = 1
        fake = MockTransportFailure(connection_error("dns"))
        episode_runner, _ = runner.build_episode_runner()
        with tempfile.TemporaryDirectory() as tmp:
            budget = runner.CarryForwardBudget(Path(tmp) / "attempts.json", 0.50, 78, 0)
            budget.records = [old]
            shared.save(budget.path, budget.records)
            result = episode_runner(run, tmp, fake, budget)
            root = Path(tmp) / run["run_id"]
            saved = json.loads((root / "transport_error.private.json").read_text())
            ledger = json.loads((Path(tmp) / "attempts.json").read_text())
            stop = json.loads((root / "stop.private.json").read_text())
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(result["status"], "transport_error")
        self.assertEqual(result["actual_tool_calls"], 0)
        self.assertEqual(stop["error_type"], "APIConnectionError")
        self.assertIn("socket.gaierror", [x["exception_class"] for x in saved["cause_chain"]])
        self.assertEqual(len(ledger), 2)
        self.assertEqual(ledger[0]["batch_attempt_index"], 1)
        self.assertEqual(ledger[0]["reserved_usd"], 0.0057288)
        self.assertEqual(ledger[1]["batch_attempt_index"], 2)
        self.assertEqual(ledger[1]["state"], "uncertain_transport_error")

    def test_false_approval_never_constructs_transport(self):
        template = runner.TEMPLATE_PATH
        with patch.object(runner.adapter, "live_transport", side_effect=AssertionError("must stay offline")):
            with self.assertRaises(PermissionError):
                runner.execute(template)


def adapter_request(run):
    from experiments.mirage_gptoss120b_ab import adapter
    return adapter.request(run["initial_messages_private"], run["tools"], run["completion_cap"])


if __name__ == "__main__":
    unittest.main()
