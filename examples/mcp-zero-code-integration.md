# 5-Minute Zero-Code OSAP Level 2 Compliance (via MCP)

Any Support or SRE AI agent that supports **Model Context Protocol (MCP)** — including **Microsoft Foundry**, **AWS Bedrock**, **Traversal**, **LangGraph**, **CrewAI**, or **Copilot Studio** — can comply with **OSAP v1.0 Level 2** in 5 minutes without writing custom protocol code.

## Step 1: Enforce Zero Direct Cloud Write
Remove production write roles (Azure Contributor, AWS write IAM, Kubernetes cluster-admin) from the external agent's identity. Leave it with **read-only telemetry access** only.

## Step 2: Connect the Agent to Your OSAP Control Plane MCP Endpoint
Point the agent's MCP client to your control plane's Streamable HTTP MCP endpoint:

```json
{
  "mcpServers": {
    "osap-control-plane": {
      "transport": "streamable-http",
      "url": "https://<control-plane.example.com>/osap/v1/<tenant-id>/mcp",
      "headers": {
        "Authorization": "Bearer <per-agent-oidc-workload-jwt>"
      }
    }
  }
}
```

> **Security note:** Always use a **per-agent OIDC workload JWT** (Entra Managed Identity / FIC, AWS STS, GCP WIF), a **revocable per-agent inbound Bearer token** (`per_agent_token`), or **timed per-agent HMAC** (`X-OSAP-Timestamp` + `X-OSAP-Nonce` signing `<timestamp>.<body>`). Shared workspace API keys are rejected by OSAP Level 2 (`403 IDENTITY_OR_SCOPE_DENIED`).

## Step 3: Instruct the Agent to Use Propose-Only Tools
Once connected over **Streamable HTTP MCP**, the control plane exposes the canonical OSAP agent tools:
- `osap_list_capabilities` — discover the exact allow-listed typed capabilities and JSON argument schemas approved for the workspace before proposing a change. It also answers a short service name with the exact one.
- `osap_submit_finding` (`osap.finding.submit`) — share typed observations, root cause, confidence, and evidence citations (pass `case_reference` or `target_resource`).
- `osap_propose_action` (`osap.action.propose`) — propose ONE bounded capability (e.g., `apps.restart_revision`, `aks.scale_deployment`) with `target_resource`, bounded `arguments`, `rationale`, and `rollback_plan`.
- `osap_permit_status` and `osap_report_done` (v1.1, optional) — for a change that the agent makes itself with a permit. It changes nothing before `may_change_now` is `true`, makes only the approved change, and then reports that it is done.
- `osap_acquire_lease` (`osap.lease.acquire`) — request a serialized single-writer lease with monotonic `fence_version`.
- `osap_handoff_capsule` (`osap.capsule.handoff`) — yield a mid-incident Continuity Capsule if halted or stalled.

## What the Control Plane Enforces at the Boundary
1. Verifies `authenticated_caller == agent_key` and checks `target_resource` against `allowed_resources`.
2. Rejects raw shell/CLI strings (`403 RAW_SHELL_FORBIDDEN`) and prompt-injection attempts (`403 PROMPT_INJECTION_BLOCKED`).
3. Serializes competing writes via monotonic **`fence_version`** leases (`409 LOCK_CONFLICT` / `409 STALE_FENCE`).
4. Queues proposals in **`pending_approval`** (`self_approval_permitted: false`) so approval, execution, and audit remain strictly under control-plane governance.
