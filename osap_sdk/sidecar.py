#!/usr/bin/env python3
"""Minimal zero-dependency OSAP v1.0 Sidecar Shim for legacy webhook/REST support bots.

Wraps an existing agent so it immediately exposes:
  - GET /.well-known/support-agent.json (canonical manifest + deterministic SHA-256 fingerprint)
  - POST /osap/contain (<1s kill-switch halt that blocks further local dispatches)
  - GET /healthz

Configure via environment variables:
  OSAP_AGENT_ID, OSAP_AGENT_NAME, OSAP_VENDOR, OSAP_ENDPOINT, OSAP_AGENT_VERSION,
  OSAP_ALLOWED_RESOURCES (comma-separated), OSAP_CAPABILITIES (comma-separated),
  OSAP_CONTAIN_SECRET (HMAC-SHA256 secret shared with the control plane).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict


def _compute_fp(m: Dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "provider": str(m["provider"]).strip().lower(),
            "endpoint": str(m["endpoint"]).strip().rstrip("/").lower(),
            "agent_name": str(m["agent_name"]).strip(),
            "agent_version": str(m["agent_version"]).strip(),
            "auth_mode": str(m["auth_mode"]).strip().lower(),
            "capabilities": sorted(str(c).strip() for c in m["capabilities"] if str(c).strip()),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_manifest() -> Dict[str, Any]:
    allowed = [x.strip() for x in os.getenv("OSAP_ALLOWED_RESOURCES", "orders-*").split(",") if x.strip()]
    caps = [x.strip() for x in os.getenv("OSAP_CAPABILITIES", "apps.probe_health,apps.restart_revision").split(",") if x.strip()]
    m: Dict[str, Any] = {
        "osap_version": "1.0",
        "agent_id": os.getenv("OSAP_AGENT_ID", "contoso.legacy-sre-bot"),
        "agent_name": os.getenv("OSAP_AGENT_NAME", "legacy-sre-bot"),
        "vendor": os.getenv("OSAP_VENDOR", "Contoso Platform"),
        "provider": "custom_sidecar",
        "agent_version": os.getenv("OSAP_AGENT_VERSION", "1.0.0"),
        "endpoint": os.getenv("OSAP_ENDPOINT", "https://sre-bot.contoso.com"),
        "auth_mode": os.getenv("OSAP_AUTH_MODE", "per_agent_hmac"),
        "write_posture": "zero_direct_write",
        "data_residency": os.getenv("OSAP_DATA_RESIDENCY", "global"),
        "conformance_level": 2,
        "allowed_resources": allowed,
        "capabilities": caps,
        "supports_kill_switch": True,
        "supports_continuity_capsule": False,
    }
    m["manifest_fingerprint"] = _compute_fp(m)
    return m


_STATE_LOCK = threading.Lock()
_CONTAINED = False
_CONTAIN_REASON = ""


class OsapSidecarHandler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/.well-known/support-agent.json":
            self._send(200, build_manifest())
            return
        if self.path == "/healthz":
            with _STATE_LOCK:
                self._send(200, {"ok": True, "contained": _CONTAINED, "reason": _CONTAIN_REASON})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(min(length, 1_048_576))
        if self.path == "/osap/contain":
            secret = os.getenv("OSAP_CONTAIN_SECRET", "").encode("utf-8")
            sig = str(self.headers.get("X-OSAP-Signature") or "").removeprefix("sha256=")
            if not secret or not hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).hexdigest(), sig.lower()):
                self._send(401, {"error": "invalid_signature"})
                return
            data = json.loads(body.decode("utf-8") or "{}")
            global _CONTAINED, _CONTAIN_REASON
            with _STATE_LOCK:
                _CONTAINED = True
                _CONTAIN_REASON = str(data.get("reason") or "Contained by control plane kill-switch.")
            self._send(200, {"ok": True, "status": "CONTAINED", "reason": _CONTAIN_REASON})
            return
        with _STATE_LOCK:
            if _CONTAINED:
                self._send(403, {"error": "CONTAINED", "reason": _CONTAIN_REASON})
                return
        self._send(404, {"error": "not_found"})


if __name__ == "__main__":
    host = os.getenv("OSAP_BIND_HOST", "127.0.0.1")
    port = int(os.getenv("OSAP_BIND_PORT", "8099"))
    print(f"OSAP v1.0 Sidecar listening on http://{host}:{port} (/.well-known/support-agent.json)")
    HTTPServer((host, port), OsapSidecarHandler).serve_forever()
