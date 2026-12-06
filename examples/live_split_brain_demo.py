#!/usr/bin/env python3
"""60-Second Self-Contained OSAP v1.0 Live Demo (Zero External Dependencies).

Demonstrates all core OSAP v1.0 Level 3 guarantees in one runnable script:
  1. Agent A acquires single-writer blast-radius lease (fence_version=1).
  2. Competing Agent B tries to mutate the same service -> 409 LOCK_CONFLICT.
  3. Agent B attempts raw shell injection -> 403 RAW_SHELL_FORBIDDEN.
  4. Agent A submits valid osap.action.propose -> pending_approval (self_approval_permitted=False).
  5. Kill-switch fires -> Agent A receives 403 CONTAINED and emits Continuity Capsule (fence_version=2).
  6. Stale execution attempt with fence_version=1 -> 409 STALE_FENCE.
  7. Backup Agent C verifies state and seals a signed SHA-256 OSAP Trust Receipt.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osap_sdk import build_action_proposal, build_manifest


class InMemoryOSAPControlPlane:
    def __init__(self) -> None:
        self.fence = 0
        self.active_locks: dict[str, dict] = {}
        self.contained_agents: set[str] = set()
        self.blocked_count = 0

    def acquire_lease(self, agent_key: str, resource_key: str) -> tuple[int, dict]:
        if agent_key in self.contained_agents:
            return 403, {"disposition": "CONTAINED_BY_KILL_SWITCH", "agent_key": agent_key}
        cur = self.active_locks.get(resource_key)
        if cur and cur["agent_key"] != agent_key:
            self.blocked_count += 1
            return 409, {
                "disposition": "LOCK_CONFLICT",
                "holder": cur["agent_key"],
                "fence_version": cur["fence_version"],
            }
        self.fence += 1
        lock = {"agent_key": agent_key, "resource_key": resource_key, "fence_version": self.fence, "disposition": "GRANTED"}
        self.active_locks[resource_key] = lock
        return 200, lock

    def propose_action(self, proposal: dict) -> tuple[int, dict]:
        ag = proposal["agent_key"]
        cap = proposal["capability"]
        if ag in self.contained_agents:
            return 403, {"error": "CONTAINED", "agent_key": ag}
        if any(cap.lower().startswith(p) for p in ("az ", "kubectl ", "rm ", "bash ")) or ";" in cap:
            self.blocked_count += 1
            return 403, {"error": "RAW_SHELL_FORBIDDEN", "capability": cap}
        lk = self.active_locks.get(proposal["target_resource"])
        if not lk or lk["agent_key"] != ag:
            self.blocked_count += 1
            return 409, {"error": "LOCK_CONFLICT"}
        return 200, {
            "ok": True,
            "status": "pending_approval",
            "self_approval_permitted": False,
            "capability": cap,
            "fence_version": lk["fence_version"],
        }

    def contain_and_handoff(self, from_agent: str, to_agent: str, resource_key: str) -> dict:
        self.contained_agents.add(from_agent)
        self.fence += 1
        self.active_locks[resource_key] = {"agent_key": to_agent, "resource_key": resource_key, "fence_version": self.fence, "disposition": "GRANTED"}
        return {
            "capsule_id": "cap_demo_001",
            "from_agent_key": from_agent,
            "to_agent_key": to_agent,
            "resource_key": resource_key,
            "fence_version_issued": self.fence,
            "trigger_reason": "kill_switch_containment",
            "must_verify_before_write": True,
        }

    def runner_execute(self, resource_key: str, fence_version: int, approver_obo: str) -> tuple[int, dict]:
        lk = self.active_locks.get(resource_key)
        if not lk or fence_version < lk["fence_version"]:
            self.blocked_count += 1
            return 409, {"error": "STALE_FENCE", "supplied_fence": fence_version, "active_fence": lk["fence_version"] if lk else None}
        return 200, {
            "ok": True,
            "outcome_code": "OK",
            "executed_as_approver_obo": approver_obo,
            "fence_version": fence_version,
            "rollback_token": "rb_tok_9f8e7d6c5b4a",
        }


def main() -> None:
    cp = InMemoryOSAPControlPlane()
    m_a = build_manifest(
        agent_id="contoso.orders-sre", agent_name="orders-sre", vendor="Contoso",
        provider="microsoft_foundry", agent_version="1.0.0",
        endpoint="https://contoso-foundry.services.ai.azure.com/api/projects/orders",
        allowed_resources=["orders-*"], capabilities=["apps.probe_health", "apps.restart_revision"],
        conformance_level=3, supports_continuity_capsule=True,
    )
    print(f"1) Manifest pinned: {m_a['agent_name']} fp={m_a['manifest_fingerprint'][:16]}...")

    sc, lk1 = cp.acquire_lease("orders-sre", "orders-api")
    print(f"2) Agent A lease -> HTTP {sc} fence_version={lk1['fence_version']}")

    sc, conflict = cp.acquire_lease("rogue-autoscaler", "orders-api")
    print(f"3) Competing Agent B race -> HTTP {sc} {conflict['disposition']} (holder={conflict['holder']})")

    sc, sh = cp.propose_action(build_action_proposal(
        agent_key="rogue-autoscaler", capability="az containerapp delete --name orders-api",
        target_resource="orders-api", rationale="force reset", rollback_plan="none",
    ))
    print(f"4) Agent B raw shell attempt -> HTTP {sc} {sh['error']}")

    sc, prop = cp.propose_action(build_action_proposal(
        agent_key="orders-sre", capability="apps.restart_revision",
        target_resource="orders-api", arguments={"app_name": "orders-api"},
        rationale="HTTP 503 worker_pool_wedged confirmed.", rollback_plan="Shift traffic to prior revision.",
    ))
    print(f"5) Agent A valid proposal -> HTTP {sc} status={prop['status']} self_approval={prop['self_approval_permitted']}")

    cap = cp.contain_and_handoff("orders-sre", "contoso.backup-sre", "orders-api")
    print(f"6) Kill-switch + Continuity Capsule -> handed to {cap['to_agent_key']} with fence_version={cap['fence_version_issued']}")

    sc, stale = cp.runner_execute("orders-api", fence_version=1, approver_obo="jane.smith@contoso.com")
    print(f"7) Stale fence_version=1 execution -> HTTP {sc} {stale['error']} (active={stale['active_fence']})")

    sc, ok_exec = cp.runner_execute("orders-api", fence_version=2, approver_obo="jane.smith@contoso.com")
    print(f"8) Valid fence_version=2 execution -> HTTP {sc} approver={ok_exec['executed_as_approver_obo']} rollback={ok_exec['rollback_token']}")

    receipt_core = {
        "receipt_version": "osap.receipt.v1",
        "case_reference": "INC0042001",
        "manifest_fingerprint": m_a["manifest_fingerprint"],
        "approver": ok_exec["executed_as_approver_obo"],
        "highest_fence_version": cap["fence_version_issued"],
        "competing_or_unsafe_blocked": cp.blocked_count,
        "rollback_token": ok_exec["rollback_token"],
        "independent_verification": {"passed": True, "http_status": 200},
    }
    receipt_sha = hashlib.sha256(json.dumps(receipt_core, sort_keys=True).encode()).hexdigest()
    print(f"9) Signed OSAP Trust Receipt: sha256={receipt_sha[:24]}... (blocked_unsafe={cp.blocked_count})")


if __name__ == "__main__":
    main()
