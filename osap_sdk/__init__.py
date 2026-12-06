"""Zero-dependency Python SDK for the Open Support Agent Protocol (OSAP v1.0)."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, List, Optional


def compute_manifest_fingerprint(
    *,
    provider: str,
    endpoint: str,
    agent_name: str,
    agent_version: str,
    auth_mode: str,
    capabilities: List[str],
) -> str:
    canonical = json.dumps(
        {
            "provider": str(provider).strip().lower(),
            "endpoint": str(endpoint).strip().rstrip("/").lower(),
            "agent_name": str(agent_name).strip(),
            "agent_version": str(agent_version).strip(),
            "auth_mode": str(auth_mode).strip().lower(),
            "capabilities": sorted(str(c).strip() for c in capabilities if str(c).strip()),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_manifest(
    *,
    agent_id: str,
    agent_name: str,
    vendor: str,
    provider: str,
    agent_version: str,
    endpoint: str,
    auth_mode: str = "entra_federated",
    write_posture: str = "zero_direct_write",
    data_residency: str = "global",
    conformance_level: int = 2,
    allowed_resources: Optional[List[str]] = None,
    capabilities: Optional[List[str]] = None,
    specialty: str = "",
    supports_kill_switch: bool = True,
    supports_continuity_capsule: bool = False,
) -> Dict[str, Any]:
    caps = list(capabilities or [])
    m: Dict[str, Any] = {
        "osap_version": "1.0",
        "agent_id": agent_id,
        "agent_name": agent_name,
        "vendor": vendor,
        "provider": provider,
        "agent_version": agent_version,
        "endpoint": endpoint.rstrip("/"),
        "auth_mode": auth_mode,
        "write_posture": write_posture,
        "data_residency": data_residency,
        "conformance_level": conformance_level,
        "allowed_resources": list(allowed_resources or []),
        "capabilities": caps,
        "supports_kill_switch": bool(supports_kill_switch),
        "supports_continuity_capsule": bool(supports_continuity_capsule),
        "manifest_fingerprint": compute_manifest_fingerprint(
            provider=provider,
            endpoint=endpoint,
            agent_name=agent_name,
            agent_version=agent_version,
            auth_mode=auth_mode,
            capabilities=caps,
        ),
    }
    if specialty:
        m["specialty"] = specialty
    return m


def build_action_proposal(
    *,
    agent_key: str,
    capability: str,
    target_resource: str,
    arguments: Optional[Dict[str, Any]] = None,
    rationale: str = "",
    rollback_plan: str = "",
    case_reference: str = "",
    stop_conditions: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "agent_key": agent_key,
        "capability": capability,
        "target_resource": target_resource,
        "arguments": dict(arguments or {}),
        "rationale": rationale,
        "rollback_plan": rollback_plan,
        "case_reference": case_reference,
        "stop_conditions": list(stop_conditions or []),
        "idempotency_key": secrets.token_hex(16),
    }


def build_continuity_capsule(
    *,
    case_reference: str,
    from_agent_key: str,
    to_agent_key: str,
    resource_key: str,
    fence_version_issued: int,
    trigger_reason: str,
    checked_evidence: List[str],
    current_hypothesis: str,
    actions_already_attempted: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "capsule_id": f"cap_{secrets.token_hex(8)}",
        "case_reference": case_reference,
        "from_agent_key": from_agent_key,
        "to_agent_key": to_agent_key,
        "resource_key": resource_key,
        "fence_version_issued": int(fence_version_issued),
        "trigger_reason": trigger_reason,
        "checked_evidence": list(checked_evidence),
        "actions_already_attempted": list(actions_already_attempted or []),
        "current_hypothesis": current_hypothesis,
        "must_verify_before_write": True,
    }


def canonical_arguments_json(arguments: Optional[Dict[str, Any]]) -> str:
    """Canonical compact sorted-key JSON used for per-action argument binding across SDKs."""
    return json.dumps(arguments if isinstance(arguments, dict) else {}, sort_keys=True, separators=(",", ":"), default=str)


def arguments_sha256(arguments: Optional[Dict[str, Any]]) -> str:
    """Normative OSAP v1.0 Section 3.4 lowercase hex SHA-256 of canonical proposal arguments."""
    return hashlib.sha256(canonical_arguments_json(arguments).encode("utf-8")).hexdigest()


def verify_trust_receipt_hash(receipt: Dict[str, Any]) -> bool:
    """Verify the SHA-256 tamper-evidence digest of an osap.receipt.v1 envelope."""
    expected = str(receipt.get("receipt_sha256") or "").strip().lower()
    if len(expected) != 64:
        return False
    core = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    calc = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    return hmac.compare_digest(expected, calc)


def sign_request_headers(agent_key: str, secret: str, raw_body: bytes) -> Dict[str, str]:
    """Generate vendor-neutral per-agent OSAP HMAC-SHA256 headers with timestamp & replay nonce."""
    ts = str(int(time.time()))
    nonce = secrets.token_hex(12)
    sig = hmac.new(secret.encode("utf-8"), ts.encode("utf-8") + b"." + raw_body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-OSAP-Agent": agent_key,
        "X-OSAP-Timestamp": ts,
        "X-OSAP-Nonce": nonce,
        "X-OSAP-Signature": f"sha256={sig}",
    }


from .client import (
    ContainedError,
    LockConflictError,
    OSAPClient,
    OSAPError,
    RawShellForbiddenError,
    StaleFenceError,
)

__all__ = [
    "build_manifest",
    "build_action_proposal",
    "build_continuity_capsule",
    "compute_manifest_fingerprint",
    "canonical_arguments_json",
    "arguments_sha256",
    "verify_trust_receipt_hash",
    "sign_request_headers",
    "OSAPClient",
    "OSAPError",
    "ContainedError",
    "StaleFenceError",
    "LockConflictError",
    "RawShellForbiddenError",
]
