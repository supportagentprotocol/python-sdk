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

    def test_arguments_sha256_canonical_cross_language_parity(self):
        from osap_sdk import arguments_sha256
        h1 = arguments_sha256({"min_replicas": 4, "app_name": "orders-api"})
        h2 = arguments_sha256({"app_name": "orders-api", "min_replicas": 4})
        self.assertEqual(h1, h2)
        self.assertEqual(h1, "430e7d86b62ad814ac47ae0736916b332dc938b96f008964aa798573083076b6")

    def test_sidecar_rejects_untimed_and_replayed_contain_hmac(self):
        from osap_sdk.sidecar import verify_timed_contain_signature
        body = b'{"reason":"drift"}'
        secret = b"sidecar-secret-1"
        # Untimed raw-body HMAC must be rejected
        raw_sig = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
        ok, err = verify_timed_contain_signature({"X-OSAP-Signature": raw_sig}, body, secret)
        self.assertFalse(ok)
        self.assertEqual(err, "TIMED_HMAC_REQUIRED")

        # Timed HMAC with fresh timestamp and unique nonce succeeds once and rejects replay
        hdrs = sign_request_headers("orders-sre", "sidecar-secret-1", body)
        ok1, _ = verify_timed_contain_signature(hdrs, body, secret)
        ok2, err2 = verify_timed_contain_signature(hdrs, body, secret)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertEqual(err2, "AUTH_REQUIRED")

    def test_client_get_case_context_and_target_only_finding(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from osap_sdk import OSAPClient

        seen = []

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                seen.append(("GET", self.path))
                raw = json.dumps({"handover_type": "osap.case_context.v1", "case_reference": "INC-9"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode() or "{}")
                seen.append(("POST", self.path, body))
                raw = json.dumps({"ok": True, "case_auto_created": True}).encode()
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
            ctx = cli.get_case_context("INC-9", target_resource="orders-api")
            self.assertEqual(ctx["handover_type"], "osap.case_context.v1")
            res = cli.submit_finding(target_resource="orders-api", summary="High 5xx rate")
            self.assertTrue(res["case_auto_created"])
            self.assertEqual(seen[0], ("GET", "/osap/v1/t1/cases/INC-9/context?target_resource=orders-api"))
            self.assertEqual(seen[1][2]["target_resource"], "orders-api")
            self.assertNotIn("case_reference", seen[1][2])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
