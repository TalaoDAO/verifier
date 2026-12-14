# Wallet Connectors — EUDI Wallet MCP

Connect Claude, Codex or another MCP client to the **EUDI Wallet (European
Digital Identity Wallet)** ecosystem for user-approved age and identity checks.
Published by WEB3 DIGITAL WALLET (Talao). Version **0.2.0 alpha**.

This repository now distributes the Wallet Connectors MCP package. The former
Flask/OIDC4VP prototype remains available in Git history at commit `77e3e36`.
No old deployment, database, Wallet profile or key is migrated by this update.

## Choose a verification purpose

| Instance | Start tool | Verified output |
| --- | --- | --- |
| Age | `start_age_verification` | `age_over_18: true` |
| Identity | `start_identity_verification` | `identity_verified: true` and explicitly selected attributes |

Both instances expose `get_verification_status`. Only `status: verified` confirms
a successful check. Identity attributes can include given/family name, birth date,
birthplace and portrait when supplied. Ask for explicit approval of each requested
attribute. The private page lists the selection before the Wallet journey; the
standard Bridge PID request may disclose more attributes to the Bridge than the
subset returned to the agent. A portrait is original base64url image data,
including JPEG 2000 if supplied, never a URL fetched by the connector.

Use a separate OIDC client, fixed callback port and MCP instance per purpose.
The user operates their own Wallet. A result does not bind the Wallet holder to
the chat author or authorize another action. No complete credential, OIDC token
or subject identifier is returned to the agent.

## Install locally

1. Register a client at [Wallet Connectors](https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=en).
   Choose age or identity, Free or Pro, and a callback such as
   `http://127.0.0.1:5088/callback` (age) or `http://127.0.0.1:5089/callback` (identity).
2. Verify your developer email and download the private JSON outside this checkout.
3. Install with Python 3.11+ and use absolute paths in your MCP host:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
chmod 600 /absolute/private/client.json
# Configure your MCP host to launch this command; stdout is MCP only:
/absolute/verifier/.venv/bin/python /absolute/verifier/server.py --config /absolute/private/client.json
```

The local transport is **stdio**. Open the private link on the same computer.
[CONNECTOR_GUIDE.md](CONNECTOR_GUIDE.md) and [INTEGRATIONS.md](INTEGRATIONS.md)
cover configuration for Claude, Codex, Cursor, VS Code and local LLM hosts.
The `.mcpb` bundle currently declares macOS support only; it is not an approved
Claude directory listing. Download the [native packages](https://wallet-connectors.com/integrations/mcp/?lang=en)
or the immutable assets attached to the GitHub release when published.

## Claude plugin (prepared for direct installation)

The repository also contains a Claude Code plugin at `plugins/wallet-connectors`
and a publisher marketplace manifest. After this commit is public, install with:

```text
/plugin install wallet-connectors --marketplace TalaoDAO/verifier
```

Select the private OIDC JSON when enabling it. This targets Claude Code on
macOS/Linux with Python 3.11+ and UV; it is not a Claude chat/web connector.
The plugin wrapper has its own version 0.1.0 and bundles runtime 0.2.0 with a
frozen dependency lockfile. See [CLAUDE_PLUGIN.md](CLAUDE_PLUGIN.md) for setup,
actual platform limits and the directory submission dossier. No Claude directory
approval or completed real Wallet journey is claimed.

## ChatGPT web and remote hosts

Remote 0.3.2 alpha now includes an independent **Flask/Authlib authorization
server with email-code login**. Planned paths are `/oauth`, `/age/mcp` and
`/identity/mcp` under `mcp.openid4vc-hub.com`. Keycloak is not required.
See [the AWS operator guide](deploy/AWS_REMOTE_MCP.md). This is local preparation;
SMTP, DNS/TLS and real host/Wallet acceptance remain to be completed.


[REMOTE.md](REMOTE.md) describes the separately self-hosted **Streamable HTTP**
server sources. Deploy HTTPS and dedicated caller OAuth, isolate caller state,
and register a dedicated HTTPS callback client. Identity uses `identity:verify`,
age uses `age:verify`. The old `https://wallet-connectors.com/mcp` URL is not an
active endpoint; neither the product page nor a loopback listener is a remote
MCP URL. Remote interoperability with a real ChatGPT/Wallet journey still requires
operator validation. No marketplace approval or certification is claimed.

## Free testing and Pro via Stripe

The connector is free software. Hosted Free verification includes **100 attempts
per UTC month, 10/day**. Native Free budgets are shared by verified developer
email. Pro ×N (N=1–100) supplies **3,900 × N attempts/month**, maximum **300 × N/day**,
for **EUR 39 × N excluding VAT/month**, after confirmed live Stripe payment.
A selection at registration does not grant paid rights. Use
[My account](https://wallet-connectors.com/access/?lang=en) to manage an eligible
application; retain the same client ID and JSON after upgrade. Failed and
abandoned attempts count. MCP keeps 3 concurrent checks and 10 starts/minute,
unmultiplied. It does not maintain a separate billing counter.

## Privacy Policy

Age mode returns status and a successful majority assertion. Identity mode returns
only selected attributes after approval. Keep private links, handles and personal
attributes out of logs. Transactions/results expire within five minutes; local
state is in process memory, remote caller state is encrypted and expires after
inactivity. Cleanup occurs on access. Closing the local process clears its memory.
The AI host may retain tool results, including portraits, in conversations under
its own policy. Local inference does not make the Wallet journey offline.
Read the [privacy policy](https://wallet-connectors.com/privacy/?lang=en) and
[terms](https://wallet-connectors.com/terms/?lang=en). Support: contact@talao.io.

## Publication and maintenance

[REGISTRY.md](REGISTRY.md) describes the official MCP Registry publication.
`server.json` describes the local macOS MCPB package only, with an immutable
GitHub Releases URL and SHA-256. It deliberately declares no hosted remote URL.
Publication does not happen merely by committing this repository.

The 0.2.0 runtime and existing release bytes are exported from the independent
Bridge repository, commit `7768cd0`. Future exports must use the allowlisted
connector sources/packages only; never export the Bridge checkout, private
configuration or an operational state directory. Keep released 0.2.0 bytes
immutable; rebuild changes as a new version. See [RELEASE_NOTES.md](RELEASE_NOTES.md).

License: GPL-3.0-only for the current connector; see [LICENSE](LICENSE). The old
prototype's Apache-2.0 license remains in its Git history.
