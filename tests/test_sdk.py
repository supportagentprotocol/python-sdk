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


if __name__ == "__main__":
    unittest.main()
