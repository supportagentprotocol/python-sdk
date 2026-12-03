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


def sign_request_headers(agent_key: str, secret: str, raw_body: bytes) -> Dict[str, str]:
    """Generate per-agent OSAP HMAC-SHA256 headers with timestamp & replay nonce."""
    ts = str(int(time.time()))
    nonce = secrets.token_hex(12)
    sig = hmac.new(secret.encode("utf-8"), ts.encode("utf-8") + b"." + raw_body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-CaseZero-Agent": agent_key,
        "X-CaseZero-Timestamp": ts,
        "X-CaseZero-Nonce": nonce,
        "X-CaseZero-Signature": f"sha256={sig}",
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
    "compute_manifest_fingerprint",
    "sign_request_headers",
    "OSAPClient",
    "OSAPError",
    "ContainedError",
    "StaleFenceError",
    "LockConflictError",
    "RawShellForbiddenError",
]
