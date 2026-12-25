# Support Agent Protocol — Python SDK & Sidecar (`osap-sdk`)

Zero-dependency Apache-2.0 Python SDK and drop-in sidecar shim for making any Support or SRE AI agent **OSAP v1.1 Level 2 compliant** in minutes.

## Two Ways to Comply

1. **Zero-Code via MCP (5 minutes):** See [`examples/mcp-zero-code-integration.md`](examples/mcp-zero-code-integration.md) — works immediately for Traversal, Microsoft Foundry, AWS Bedrock, LangGraph, CrewAI, and Copilot Studio.
2. **Python SDK / Drop-In Sidecar (30 minutes):**
   ```python
   from osap_sdk import build_manifest, build_action_proposal, OSAPClient, sign_request_headers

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
   ```

   `OSAPClient` supports the agent-side wire operations `acquire_lease`, `release_lease`, `submit_finding`, `propose_action`, `permit_status`, `wait_for_permit`, `report_done`, `handoff_capsule`, and `get_trust_receipt`.

## Make One Approved Change Yourself (v1.1)

With a permit, your agent makes an approved change with its own tools. It has no write access before the approval and none afterwards.

```python
asked = client.propose_action(capability="permit.<from osap_list_capabilities>", target_resource="<exact name>", rationale="Its memory is full.", rollback_plan="None needed for a restart.")
permit = client.wait_for_permit(asked["permit_id"])      # a person approves, then the access opens
try:
    restart_the_service(permit["target_resource"])       # exactly this change, and only until permit["until"]
finally:
    client.report_done(asked["permit_id"], "Restarted it.")   # the access closes at once
```

## Run the Drop-In Sidecar

```bash
python -m osap_sdk.sidecar
# Exposes GET /.well-known/support-agent.json and POST /osap/contain (<1s timed-HMAC kill-switch)
```
