"""Zero-dependency HTTP client for OSAP v1.0 Support & SRE agents."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from . import build_action_proposal, sign_request_headers


class OSAPError(RuntimeError):
    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(f"HTTP {status_code} {code}: {message}")
        self.status_code = status_code
        self.code = code
        self.message = message


class ContainedError(OSAPError):
    """Raised on 403 CONTAINED — compliant agents MUST halt all work immediately."""


class StaleFenceError(OSAPError):
    """Raised on 409 STALE_FENCE — another writer superseded this agent's fence_version."""


class LockConflictError(OSAPError):
    """Raised on 409 LOCK_CONFLICT — another agent holds the single-writer blast-radius lock."""


class RawShellForbiddenError(OSAPError):
    """Raised on 403 RAW_SHELL_FORBIDDEN — only typed capabilities are permitted."""


class OSAPClient:
    """Client for talking to any OSAP v1.0 Control Plane (e.g., CaseZero)."""

    def __init__(
        self,
        *,
        base_url: str,
        tenant_id: str,
        agent_key: str,
        hmac_secret: str = "",
        oidc_bearer_token: str = "",
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id
        self.agent_key = agent_key
        self.hmac_secret = hmac_secret
        self.oidc_bearer_token = oidc_bearer_token
        self.timeout_s = timeout_s
        self.contained = False

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self.contained and method != "GET":
            raise ContainedError(403, "CONTAINED", "Agent already halted by kill-switch.")
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
        if self.hmac_secret:
            headers = sign_request_headers(self.agent_key, self.hmac_secret, raw)
        elif self.oidc_bearer_token:
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.oidc_bearer_token}",
                "X-OSAP-Agent": self.agent_key,
            }
        else:
            raise ValueError("OSAPClient requires either hmac_secret or oidc_bearer_token (no shared API keys).")
        req = urllib.request.Request(
            self.base_url + path,
            data=(raw if method != "GET" else None),
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            body_txt = exc.read().decode("utf-8", errors="replace")
            if "CONTAINED" in body_txt:
                self.contained = True
                raise ContainedError(exc.code, "CONTAINED", body_txt) from exc
            if "STALE_FENCE" in body_txt:
                raise StaleFenceError(exc.code, "STALE_FENCE", body_txt) from exc
            if "LOCK_CONFLICT" in body_txt:
                raise LockConflictError(exc.code, "LOCK_CONFLICT", body_txt) from exc
            if "RAW_SHELL_FORBIDDEN" in body_txt:
                raise RawShellForbiddenError(exc.code, "RAW_SHELL_FORBIDDEN", body_txt) from exc
            raise OSAPError(exc.code, "OSAP_ERROR", body_txt) from exc

    def acquire_lease(self, resource_key: str, proposed_action: str, case_reference: str = "", lease_seconds: int = 90) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/osap/v1/{self.tenant_id}/leases/acquire",
            {
                "agent_key": self.agent_key,
                "resource_key": resource_key,
                "proposed_action": proposed_action,
                "case_reference": case_reference,
                "lease_seconds": lease_seconds,
            },
        )

    def release_lease(self, lock_id: str, *, promote_queued: bool = False) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/osap/v1/{self.tenant_id}/leases/{lock_id}/release",
            {"agent_key": self.agent_key, "promote_queued": bool(promote_queued)},
        )

    def propose_action(
        self,
        *,
        capability: str,
        target_resource: str,
        arguments: Optional[Dict[str, Any]] = None,
        rationale: str,
        rollback_plan: str,
        case_reference: str = "",
        stop_conditions: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        proposal = build_action_proposal(
            agent_key=self.agent_key,
            capability=capability,
            target_resource=target_resource,
            arguments=arguments,
            rationale=rationale,
            rollback_plan=rollback_plan,
            case_reference=case_reference,
            stop_conditions=stop_conditions,
        )
        return self._request("POST", f"/osap/v1/{self.tenant_id}/actions/propose", proposal)

    def submit_finding(
        self,
        *,
        summary: str,
        case_reference: str = "",
        target_resource: str = "",
        confidence: float = 0.8,
        observations: Optional[List[str]] = None,
        vendor: str = "",
    ) -> Dict[str, Any]:
        if not case_reference and not target_resource:
            raise ValueError("submit_finding requires case_reference or target_resource.")
        payload: Dict[str, Any] = {
            "agent_key": self.agent_key,
            "vendor": vendor,
            "summary": summary,
            "confidence": confidence,
            "observations": list(observations or []),
            "trust": "untrusted_external_agent_output",
        }
        if case_reference:
            payload["case_reference"] = case_reference
        if target_resource:
            payload["target_resource"] = target_resource
        return self._request("POST", f"/osap/v1/{self.tenant_id}/findings", payload)

    def get_case_context(self, case_reference: str, *, target_resource: str = "") -> Dict[str, Any]:
        """Pull fail-closed egress-redacted case context and active Continuity Capsule (osap.case.context)."""
        q = f"?target_resource={urllib.parse.quote(target_resource, safe='')}" if target_resource else ""
        return self._request("GET", f"/osap/v1/{self.tenant_id}/cases/{urllib.parse.quote(case_reference, safe='')}/context{q}")

    def handoff_capsule(self, capsule: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", f"/osap/v1/{self.tenant_id}/capsules/handoff", capsule)

    def get_trust_receipt(self, case_reference: str) -> Dict[str, Any]:
        return self._request("GET", f"/osap/v1/{self.tenant_id}/receipts/{urllib.parse.quote(case_reference, safe='')}")
