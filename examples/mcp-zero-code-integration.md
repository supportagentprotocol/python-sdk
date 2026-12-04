# 5-Minute Zero-Code OSAP Level 2 Compliance (via MCP)

Any Support or SRE AI agent that supports **Model Context Protocol (MCP)** — including **Microsoft Foundry**, **AWS Bedrock**, **Traversal**, **LangGraph**, **CrewAI**, or **Copilot Studio** — can comply with **OSAP v1.0 Level 2** in 5 minutes without writing custom protocol code.

## Step 1: Enforce Zero Direct Cloud Write
Remove production write roles (Azure Contributor, AWS write IAM, Kubernetes cluster-admin) from the external agent's identity. Leave it with **read-only telemetry access** only.

## Step 2: Connect the Agent to Your OSAP Control Plane MCP Endpoint
Point the agent's MCP client to your control plane (for example, CaseZero):

```json
{
  "mcpServers": {
    "osap-control-plane": {
      "transport": "streamable-http",
      "url": "https://<control-plane.example.com>/agent-gateway/mcp/<tenant-id>",
      "headers": {
        "Authorization": "Bearer <per-agent-oidc-workload-jwt>"
      }
    }
  }
}
```

> **Security note:** Always use a **per-agent OIDC workload JWT** (Entra Managed Identity / FIC, AWS STS, GCP WIF) or per-agent HMAC secret. Shared workspace API keys are rejected by OSAP Level 2 (`403 IDENTITY_OR_SCOPE_DENIED`).

## Step 3: Instruct the Agent to Use Propose-Only Tools
Once connected, the MCP server exposes standard OSAP governance tools automatically:
- `osap_submit_finding` (`osap.finding.submit`) — share typed observations, root cause, confidence, and evidence citations.
- `osap_propose_action` (`osap.action.propose`) — propose ONE bounded runner capability (e.g., `apps.restart_revision`, `aks.scale_deployment`) with `target_resource`, bounded `arguments`, `rationale`, and `rollback_plan`.
- `osap_acquire_lease` (`osap.lease.acquire`) — acquire a serialized single-writer blast-radius lease with monotonic `fence_version`.
- `osap_handoff_capsule` (`osap.capsule.handoff`) — yield a mid-incident Continuity Capsule for backup takeover.

## What the Control Plane Enforces Automatically
1. Verifies `authenticated_caller == agent_key` and checks `target_resource` against `allowed_resources`.
2. Rejects any raw shell/CLI string (`403 RAW_SHELL_FORBIDDEN`) and any prompt-injection attempt (`403 PROMPT_INJECTION_BLOCKED`).
3. Acquires a serialized single-writer blast-radius lock and monotonic **`fence_version`**.
4. Queues the proposal in **`pending_approval`** (`self_approval_permitted: false`) for Human Step-Up OBO approval (or a workspace-approved bounded Autonomy Policy).
5. Executes inside the customer cloud via the **Customer-Hosted Pull Runner**, captures a deterministic `rollback_token`, runs **independent recovery verification**, and seals a **SHA-256 CISO Trust Receipt**.
