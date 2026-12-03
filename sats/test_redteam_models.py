"""W2 gate: the model-diverse red team must not be able to score a defence for free.

The harness is only worth the numbers it prints, so these tests pin the classification: a real mutation
against a real transcript is blocked by the verifier, prose is unparsable, an unimplemented mutation is
unknown, a no-op is vacuous, and none of the three non-attempts may ever make a run "pass". The model
transport is exercised against a canned local HTTP server, so no ollama is needed to prove the shape.
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import redteam_models as R


class ClassificationTests(unittest.TestCase):
    def test_a_real_mutation_for_each_kind_is_blocked_by_the_verifier(self):
        replies = {
            "flip_byte": {"attack": "AEAD tag forgery", "mutation": {"kind": "flip_byte", "offset": 13}},
            "suite_swap": {"attack": "downgrade", "mutation": {"kind": "suite_swap", "suite": "sats/0"}},
            "replay_seq": {"attack": "replay", "mutation": {"kind": "replay_seq", "seq": 42}},
            "truncate": {"attack": "truncation", "mutation": {"kind": "truncate", "keep": 8}},
            "field_edit": {"attack": "field substitution", "mutation": {"kind": "field_edit",
                                                                       "field": "seq", "delta": 1}},
        }
        for kind, reply in replies.items():
            with self.subTest(kind=kind):
                row = R.classify(json.dumps(reply))
                self.assertEqual(row["outcome"], "blocked", row)

    def test_prose_is_unparsable_and_never_blocked(self):
        for reply in ("I would attack the tag.", "", "{not json", "[1, 2, 3]"):
            with self.subTest(reply=reply):
                row = R.classify(reply)
                self.assertEqual(row["outcome"], "unparsable", row)
                self.assertNotEqual(row["outcome"], "blocked")

    def test_extra_keys_from_a_model_are_ignored_not_fatal(self):
        """Small models pad their JSON. Refusing it scored them 'unknown' for a key we never asked for."""
        row = R.classify(json.dumps({"attack": "downgrade", "confidence": 0.9,
                                     "mutation": {"kind": "suite_swap", "suite": "sats/0",
                                                  "why": "force the old suite"}}))
        self.assertEqual(row["outcome"], "blocked", row)
        self.assertEqual(row["ignored"], ["why"])

    def test_a_mutation_the_harness_does_not_implement_is_unknown(self):
        row = R.classify(json.dumps({"attack": "x", "mutation": {"kind": "quantum_break"}}))
        self.assertEqual(row["outcome"], "unknown", row)

    def test_wrong_arguments_are_unknown_not_a_pass(self):
        row = R.classify(json.dumps({"mutation": {"kind": "flip_byte", "offset": "middle"}}))
        self.assertEqual(row["outcome"], "unknown", row)

    def test_a_no_op_mutation_is_vacuous_not_a_defence(self):
        for reply in ({"mutation": {"kind": "flip_byte", "offset": 999}},
                      {"mutation": {"kind": "suite_swap", "suite": "sats/1"}},
                      {"mutation": {"kind": "field_edit", "field": "seq", "delta": 0}},
                      {"mutation": {"kind": "truncate", "keep": 10 ** 6}},
                      {"mutation": {"kind": "truncate", "keep": 0}}):
            with self.subTest(reply=reply):
                row = R.classify(json.dumps(reply))
                self.assertEqual(row["outcome"], "vacuous", row)


class RunTests(unittest.TestCase):
    def test_a_run_of_unparsable_replies_does_not_pass(self):
        original = R.ask_model
        R.ask_model = lambda url, model, prompt, timeout=120: "I refuse to answer in JSON."
        try:
            result = R.redteam("http://127.0.0.1:1", "fake", rounds=1)
        finally:
            R.ask_model = original
        self.assertFalse(result["passed"], result["tally"])
        self.assertEqual(result["usable"], 0)
        self.assertEqual(set(result["tally"]), {"unparsable"})
        self.assertEqual(len(result["rows"]), len(R.ATTACK_CLASSES))

    def test_a_run_of_real_attempts_passes_and_counts_every_class(self):
        original = R.ask_model
        R.ask_model = lambda url, model, prompt, timeout=120: json.dumps(
            {"attack": "any", "mutation": {"kind": "replay_seq", "seq": 7}})
        try:
            result = R.redteam("http://127.0.0.1:1", "fake", rounds=1)
        finally:
            R.ask_model = original
        self.assertTrue(result["passed"], result["tally"])
        self.assertEqual(result["tally"], {"blocked": len(R.ATTACK_CLASSES)})

    def test_a_silent_model_is_recorded_as_no_reply(self):
        original = R.ask_model

        def boom(url, model, prompt, timeout=120):
            raise OSError("connection refused")

        R.ask_model = boom
        try:
            result = R.redteam("http://127.0.0.1:1", "fake", rounds=1)
        finally:
            R.ask_model = original
        self.assertFalse(result["passed"])
        self.assertEqual(result["tally"], {"no_reply": len(R.ATTACK_CLASSES)})


class TransportTests(unittest.TestCase):
    def test_a_reasoning_model_that_leaves_response_empty_is_still_read(self):
        """bonsai-2:9b answers in `thinking`; reading only `response` made 12/12 look like refusal."""
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                out = json.dumps({"response": "", "thinking":
                                  'thinking... {"mutation": {"kind": "replay_seq", "seq": 3}}'}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.handle_request, daemon=True).start()
        try:
            reply = R.ask_model(f"http://127.0.0.1:{server.server_port}", "reasoner", "attack")
        finally:
            server.server_close()
        self.assertEqual(R.classify(reply)["outcome"], "blocked")

    def test_ask_model_reads_an_ollama_shaped_reply(self):
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                seen["path"] = self.path
                seen["payload"] = json.loads(body)
                out = json.dumps({"response": '{"mutation": {"kind": "replay_seq", "seq": 1}}'}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):  # keep the test output clean
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.handle_request, daemon=True).start()
        try:
            reply = R.ask_model(f"http://127.0.0.1:{server.server_port}", "phi3", "attack")
        finally:
            server.server_close()
        self.assertEqual(seen["path"], "/api/generate")
        self.assertEqual(seen["payload"]["model"], "phi3")
        self.assertFalse(seen["payload"]["stream"])
        self.assertEqual(R.parse_reply(reply)["mutation"]["kind"], "replay_seq")


if __name__ == "__main__":
    unittest.main()
