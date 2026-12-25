"""Unit tests for osap_sdk manifest, fingerprint, proposal, and per-agent HMAC signing."""
import hashlib
import hmac
import json
import unittest

from osap_sdk import build_action_proposal, build_manifest, sign_request_headers


class TestOsapSdk(unittest.TestCase):
    def test_manifest_fingerprint_is_deterministic_across_capability_order(self):
        m1 = build_manifest(
            agent_id="contoso.orders",
            agent_name="orders-sre",
            vendor="Contoso",
            provider="a2a_v1",
            agent_version="1.0.0",
            endpoint="https://sre.contoso.com/a2a/",
            capabilities=["apps.restart_revision", "apps.probe_health"],
            allowed_resources=["orders-*"],
        )
        m2 = build_manifest(
            agent_id="contoso.orders",
            agent_name="orders-sre",
            vendor="Contoso",
            provider="a2a_v1",
            agent_version="1.0.0",
            endpoint="https://sre.contoso.com/a2a",
            capabilities=["apps.probe_health", "apps.restart_revision"],
            allowed_resources=["orders-*"],
        )
        self.assertEqual(m1["manifest_fingerprint"], m2["manifest_fingerprint"])
        self.assertEqual(len(m1["manifest_fingerprint"]), 64)

    def test_sign_request_headers_matches_hmac_sha256(self):
        prop = build_action_proposal(
            agent_key="orders-sre",
            capability="apps.restart_revision",
            target_resource="orders-api",
            rationale="HTTP 503 confirmed.",
            rollback_plan="Shift traffic to prior revision.",
        )
        raw = json.dumps(prop).encode("utf-8")
        hdrs = sign_request_headers("orders-sre", "secret-xyz", raw)
        ts = hdrs["X-OSAP-Timestamp"]
        expected = "sha256=" + hmac.new(b"secret-xyz", ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
        self.assertEqual(hdrs["X-OSAP-Signature"], expected)
        self.assertEqual(hdrs["X-OSAP-Agent"], "orders-sre")
        self.assertTrue(hdrs["X-OSAP-Nonce"])

    def test_continuity_capsule_and_trust_receipt_hash_verification(self):
        from osap_sdk import build_continuity_capsule, verify_trust_receipt_hash
        cap = build_continuity_capsule(
            case_reference="INC100",
            from_agent_key="orders-sre",
            to_agent_key="backup-sre",
            resource_key="orders-api",
            fence_version_issued=2,
            trigger_reason="kill_switch_containment",
            checked_evidence=["HTTP 503"],
            current_hypothesis="Wedged pool",
        )
        self.assertTrue(cap["must_verify_before_write"])
        core = {"receipt_version": "osap.receipt.v1", "case_reference": "INC100", "passed": True}
        sha = hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()
        self.assertTrue(verify_trust_receipt_hash({**core, "receipt_sha256": sha}))
        self.assertFalse(verify_trust_receipt_hash({**core, "passed": False, "receipt_sha256": sha}))

    def test_sidecar_rejects_untimed_and_replayed_contain_hmac(self):
        from osap_sdk.sidecar import verify_timed_contain_signature
        body = b'{"reason":"drift"}'
        secret = b"sidecar-secret-1"
        raw_sig = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
        ok, err = verify_timed_contain_signature({"X-OSAP-Signature": raw_sig}, body, secret)
        self.assertFalse(ok)
        self.assertEqual(err, "TIMED_HMAC_REQUIRED")

        hdrs = sign_request_headers("orders-sre", "sidecar-secret-1", body)
        ok1, _ = verify_timed_contain_signature(hdrs, body, secret)
        ok2, err2 = verify_timed_contain_signature(hdrs, body, secret)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertEqual(err2, "AUTH_REQUIRED")

    def test_client_waits_for_its_permit_and_ends_it(self):
        from osap_sdk.client import OSAPClient, PermitError, may_change_now

        cli = OSAPClient(base_url="https://control-plane.example.com", tenant_id="t1", agent_key="orders-sre", hmac_secret="sec")
        opened = {"state": "open", "may_change_now": True, "until": "2999-01-01T00:00:00Z"}
        answers, seen = [{"state": "waiting_for_approval", "may_change_now": False}, {"state": "opening", "may_change_now": False}, opened], []

        def request(method, path, payload=None):
            seen.append((method, path, payload))
            return answers.pop(0) if method == "GET" else {"state": "closing", "may_change_now": False}

        cli._request = request
        self.assertEqual(cli.wait_for_permit("prm 1", sleep=lambda s: None), opened)
        self.assertEqual([p for _, p, _ in seen], ["/osap/v1/t1/permits/prm%201?wait=20"] * 3)
        cli.report_done("prm 1", "Restarted it.")
        self.assertEqual(seen[-1], ("POST", "/osap/v1/t1/permits/prm%201/done", {"note": "Restarted it."}))
        answers.append({"state": "refused", "may_change_now": False, "next": "A person refused it."})
        with self.assertRaisesRegex(PermitError, "A person refused it"):
            cli.wait_for_permit("prm 1", sleep=lambda s: None)
        self.assertFalse(may_change_now({**opened, "until": "2020-01-01T00:00:00Z"}))
        self.assertFalse(may_change_now({"state": "open", "may_change_now": True}))
        self.assertFalse(may_change_now({**opened, "state": "closing"}))

    def test_a_blocked_agent_halts_and_other_refusals_keep_their_code(self):
        import io
        import urllib.error
        from unittest import mock

        from osap_sdk.client import ContainedError, OSAPClient, OSAPError

        cli = OSAPClient(base_url="https://control-plane.example.com", tenant_id="t1", agent_key="orders-sre", hmac_secret="sec")

        def refuse(status, words):
            body = json.dumps({"detail": words}).encode()
            return mock.patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError("u", status, "", {}, io.BytesIO(body)))

        with refuse(409, "SERVICE_BUSY: Another agent has a permit for orders-api now."), self.assertRaises(OSAPError) as busy:
            cli.permit_status("prm_1")
        self.assertEqual((busy.exception.status_code, busy.exception.code), (409, "SERVICE_BUSY"))
        self.assertFalse(cli.contained)
        with refuse(403, "EXTERNAL_AGENT_BLOCKED: Agent status is 'quarantined'."), self.assertRaises(ContainedError):
            cli.permit_status("prm_1")
        self.assertTrue(cli.contained)

    def test_client_target_only_finding(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from osap_sdk import OSAPClient

        seen = []

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode() or "{}")
                seen.append(("POST", self.path, body))
                raw = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cli = OSAPClient(base_url=f"http://127.0.0.1:{port}", tenant_id="t1", agent_key="orders-sre", hmac_secret="sec")
            res = cli.submit_finding(target_resource="orders-api", summary="High 5xx rate")
            self.assertTrue(res["ok"])
            self.assertEqual(seen[0][1], "/osap/v1/t1/findings")
            self.assertEqual(seen[0][2]["target_resource"], "orders-api")
            self.assertNotIn("case_reference", seen[0][2])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
