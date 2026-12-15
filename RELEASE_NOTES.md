# Hosted MCP 0.3.4 — local candidate, 2026-12-15

- Withdraw native packages, desktop manifest, Claude Code wrapper and registry publishing workflow.
- Keep hosted OAuth/MCP, shared verification modules and AWS configuration intact.
- Remove local stdio launcher; retain shared MCP tool definitions and tests.
- Custom API verification/issuance is planned, not implemented. No AWS rollout.

# MCP 0.2.0 alpha

- Age proof and standard PID identity through the Wallet Connectors OIDC Bridge.
- Explicit attribute selection, name, date/place of birth and disclosed portrait.
- Local stdio and separately deployed HTTPS/OAuth remote source packages.
- Existing Free and Stripe Pro budgets; paid rights only after payment confirmation.
- Native macOS MCPB, manual ZIP and remote sources ZIP are byte-for-byte identical
  to the already distributed Bridge 0.2.0 artifacts. No secrets or operational data.
- The former public verifier prototype is retained in Git history, not migrated.
- Automated fixture tests do not establish a real Wallet journey, Claude/ChatGPT
  interoperability, official EUDI certification or directory approval.
