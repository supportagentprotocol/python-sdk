# Support Agent Protocol — Python SDK & Sidecar (`osap-sdk`)

Zero-dependency Apache-2.0 Python SDK and drop-in sidecar shim for making any Support or SRE AI agent **OSAP v1.0 Level 2 compliant** in minutes.

## Two Ways to Comply

1. **Zero-Code via MCP (5 minutes):** See [`examples/mcp-zero-code-integration.md`](examples/mcp-zero-code-integration.md) — works immediately for Traversal, Microsoft Foundry, AWS Bedrock, LangGraph, CrewAI, and Copilot Studio.
2. **Python SDK / Drop-In Sidecar (30 minutes):**
   ```python
   from osap_sdk import arguments_sha256, build_manifest, build_action_proposal, OSAPClient, sign_request_headers

   manifest = build_manifest(
       agent_id="contoso.orders-sre",
       agent_name="orders-sre",
       vendor="Contoso SRE",
       provider="a2a_v1",
       agent_version="1.0.0",
       endpoint="https://orders-sre.contoso.com/a2a",
       auth_mode="per_agent_hmac",
       allowed_resources=["orders-*"],
       capabilities=["apps.probe_health", "apps.restart_revision"],
   )
   proposal = build_action_proposal(
       agent_key="orders-sre",
       capability="apps.restart_revision",
       target_resource="orders-api",
       arguments={"app_name": "orders-api"},
       rationale="HTTP 503 worker_pool_wedged confirmed by live probe.",
       rollback_plan="Shift 100% traffic to prior healthy revision.",
   )
   args_digest = arguments_sha256(proposal["arguments"])  # cross-language per-action binding digest
   ```

   `OSAPClient` supports all 7 neutral wire operations (`acquire_lease`, `release_lease`, `submit_finding` by `case_reference` or `target_resource`, `get_case_context`, `propose_action`, `handoff_capsule`, and `get_trust_receipt`).

## Run the 60-Second Split-Brain, Fencing & Kill-Switch Demo

```bash
python examples/live_split_brain_demo.py
```

## Run the Drop-In Sidecar

```bash
python -m osap_sdk.sidecar
# Exposes GET /.well-known/support-agent.json and POST /osap/contain (<1s kill-switch)
```
