# Claude directory submission — local plugin

Prepared 13 December 2026. Runtime 0.2.0, Claude plugin 0.1.0. Not submitted or
approved by this preparation. The official MCP Registry entry is already active;
that is separate from Claude directory review and from the older Glama record.

## Source to enter in the portal

- Type: **Plugin bundle**, not remote MCP connector.
- Repository: `https://github.com/TalaoDAO/verifier`.
- Plugin path: `plugins/wallet-connectors`.
- Tracked branch: `master`.
- Name: Wallet Connectors — EUDI Wallet.
- Operator: WEB3 DIGITAL WALLET (Talao).
- Contact: contact@talao.io.
- Documentation, support, terms and privacy URLs are in `.claude-plugin/plugin.json`.

The folder contains the native source, `.mcp.json`, a consent/workflow skill,
README, license, icon and `uv.lock`. It includes no ZIP, MCPB or compiled program.
`userConfig` prompts for one private OIDC JSON path. No OAuth client secret,
reviewer credential or operational configuration is committed. The source
refresher at `scripts/build_claude_plugin.py` only copies native runtime files.

## Supported surface and installation prerequisites

This configuration targets **Claude Code on macOS/Linux**, not Claude chat/web.
It requires local Python 3.11+, UV and a Claude Code version supporting the
manifest's configuration fields. It uses the official frozen/isolated UV launch
form and public PyPI lockfile, without Python downloads or source builds.
Required `userConfig` values have no defaults, so Cowork skips this local server;
do not advertise Cowork as working until a compatible setup is supplied/tested.
Windows remains unsupported because the runtime enforces Unix private-file modes.
Each instance uses one OIDC purpose. Test age and identity with separate JSONs
and callback ports; do not infer one proof from the other.

## Local validation completed

- Claude Code 2.1.346: strict plugin manifest validation passed.
- UV 0.13.15: frozen wheel-only installation succeeded with Python 3.12.3.
- The advertised UV argv started the real stdio server from another directory,
  with spaces and punctuation in the private configuration path. SDK initialize,
  tool listing and a pending start succeeded for both age and identity fixtures.
- Skill frontmatter validation passed. These checks used fictitious configuration
  and did not connect to an operational issuer or generate a Wallet proof.

## Evidence to complete before submitting

- Run `claude plugin validate ./plugins/wallet-connectors --strict`.
- Load with `claude --plugin-dir ./plugins/wallet-connectors` and choose the JSON.
- Test each purpose with a real compatible Wallet in the chosen host, including
  success, refusal, expiry and a missing portrait. No real Wallet result is
  asserted by the SDK's fixture tests.
- Confirm explicit attribute selection, no raw token/credential output and no
  cross-user or cross-purpose result reuse. Keep evidence free of personal data.
- Verify Free access and paid-plan messaging; use an operator-controlled test
  for Stripe if needed. Stripe test payment must not grant live paid rights.

## Portal

Go to https://claude.ai/directory/manage using a paid Claude account that can
submit, with a GitHub connection allowed to push to the repository. Choose
**Submit new → Plugin bundle**, enter the source above, then **Validate**.
Resolve findings before continuing. Frozen Python dependencies can require
human review; local syntax validation is not directory approval.

Data-handling answers: the plugin can receive personal identity data and a
portrait after consent, uses the operator's verification service, keeps local
state in memory for at most five minutes on access-based cleanup, and adds no
chat-history collection, telemetry or persistent identity database. The AI host's
retention is separate. The standard Wallet/Bridge request can receive more
attributes than the subset returned to the agent. Do not invent a support SLA,
certification, completed Wallet test or review outcome.

Do not accept directory terms or submit policy attestations on the operator's
behalf without their confirmation at that step. Keep automatic publication off
for the first submission. The operator must review the final policy statements.

References checked 13 December 2026:
- https://claude.com/docs/plugins/submit
- https://claude.com/docs/plugins/build
- https://claude.com/docs/plugins/platform-support
- https://claude.com/docs/plugins/pre-submission-checklist
- https://code.claude.com/docs/en/plugins/manifest-reference
