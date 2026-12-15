# Hosted MCP — candidate 0.3.4

## Status — 15 December 2026

The hosted server is retained. The downloadable desktop/stdio plugins and Claude
Code wrapper are withdrawn. The two personal ChatGPT plugins were uninstalled.
No new plugin directory submission is planned. Historical external listings and
GitHub releases have not been deleted by this local cleanup.

AWS was last confirmed at 0.3.3 (`ad6a3361894c664d8d8097b6f847ae5b10158045`).
The age Wallet test on 14 December returned `verified` and `age_over_18: true`.
Identity Wallet acceptance has not been confirmed. Candidate 0.3.4 is local only.

## Existing architecture

Assistant → OAuth-protected hosted MCP → OIDC Bridge → Wallet.

- Age resource: `https://mcp.openid4vc-hub.com/age/mcp`, scope `age:verify`.
- Identity resource: `https://mcp.openid4vc-hub.com/identity/mcp`, scope `identity:verify`.
- OAuth issuer: `https://mcp.openid4vc-hub.com/oauth`.
- Caller login uses an email code. This does not verify civil identity or age.
- Wallet consent is a separate OIDC flow through the Bridge.
- Identity requests require explicit attributes; only verified selected values are returned.
- `pending` or an assistant statement is never a successful proof.

`remote_server.py` and `oauth_server.py` remain the service entry points. Shared
modules under `eudi_age_mcp/` are retained, including shared tool definitions,
OIDC validation, private state and the browser verification flow. The withdrawn
root stdio launcher, native manifests, Claude wrapper and registry publishing
workflow are removed. Tests keep isolated legacy client fixtures for protocol
regression; these fixtures are not a distributed plugin.

## Operations

See [AWS service guide](deploy/AWS_REMOTE_MCP.md) and
[first-install reference](deploy/AWS_REMOTE_COMMANDS.md). This is an existing
installation: do not rerun private configuration generation or recreate clients.
Keep runtime under `/opt/wallet-connectors-mcp/runtime`, its private environment,
private configs, state, Nginx vhost, TLS certificate, DNS and service users.
Do not stop the OAuth, age or identity services for the plugin cleanup.

Agent OAuth credentials and Bridge OIDC client credentials are different. Preserve
all active keys and client IDs; no migration or credential rotation is required.
Existing Free/Pro rights and quotas remain enforced by the current backend.

## Next architecture — not implemented

Assistant → MCP → Hub Custom APIs → Wallet. The intended scope includes verification
and issuance of authorized credential types. API keys stay on the server and
application rights, quotas, schema and any required business approval must be
enforced before issuance. Removing native plugins does not implement that change.
