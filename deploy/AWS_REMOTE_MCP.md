> Current status (2026-12-15): hosted server retained, native plugins withdrawn.
> Local candidate 0.3.4; AWS last confirmed 0.3.3. The first-install procedure below
> is historical setup guidance, not an instruction to reinstall the existing service.

# Remote MCP AWS preparation — 0.3.3 alpha

Status: prepared locally, not deployed. The selected authorization server is Flask/Authlib with email-code login; no Keycloak URL is required. Do not publish these endpoints in a directory before a real authenticated Wallet journey succeeds.

## Architecture

Operator-selected DNS name, `mcp.openid4vc-hub.com`, two isolated MCP services and one isolated OAuth service:

| Purpose | MCP resource and audience | Scope | Local port |
| --- | --- | --- | --- |
| Age | https://mcp.openid4vc-hub.com/age/mcp | age:verify | 5090 |
| Identity | https://mcp.openid4vc-hub.com/identity/mcp | identity:verify | 5091 |
| OAuth issuer | https://mcp.openid4vc-hub.com/oauth | — | 5092 |

OAuth authenticates the agent caller through Flask/Authlib and a code sent by email. A separate OIDC flow obtains the user's Wallet proof through the existing Bridge. Native desktop plugins are withdrawn.

## Prerequisites and configuration

Inventory systemd units, Nginx vhosts, public IP and listening ports first (`systemctl list-units --type=service`, `sudo nginx -T`, `sudo ss -ltnp`). Preserve the existing Hub, Bridge, admin, site and sandbox services. Reserve 5090/5091/5092 only if unused.

Copy `deploy/aws/oauth-clients.example.json` outside the checkout. Replace every placeholder with the exact callback displayed by each agent and use a distinct client ID per agent and purpose. No callback is inferred. Entries accept an optional `token_endpoint_auth_method`: `none` (public PKCE, default), `client_secret_basic` or `client_secret_post`. Choose the method supported by the host. There is no DCR/CIMD endpoint: a predefined client must be supported.

Generate private files offline using an environment with `requirements-oauth.txt` installed:

```sh
python3 scripts/prepare_remote_aws.py --clients /private/oauth-clients.json --output /private/mcp-prepared
```

The output must be new or empty, outside the checkout. It contains a fresh RSA signing key, session/HMAC secret, separate MCP configuration and optional `agent-client-secrets.json`. All output directories are 0700 and files 0600. Nothing is sent to AWS or email. Keep these files private; do not paste them into tickets or commit them. For existing deployments preserve the original keys, subjects and state, and manually review changes instead of regenerating configuration.

Complete `oauth/oauth.json` SMTP fields with the approved email provider's actual host, port 465 (TLS) or 587 (STARTTLS), credentials and verified sender. SMTP placeholders fail startup. Never reuse Hub secrets through runtime imports. No email is sent until the user requests a code. Verify sender authorization and real delivery with the operator before opening the service publicly. No account is created in the Hub/Bridge by OAuth login, and it opens no paid rights.

Register two **web OIDC** clients in the Bridge, purpose age verification and standard identity respectively. Use the Other OIDC integration, not the native MCP integration that forces loopback callbacks. Exact redirects:

- https://mcp.openid4vc-hub.com/age/callback
- https://mcp.openid4vc-hub.com/identity/callback

Download each private Bridge client JSON through the normal owner registration process. The operator completes email verification; these files must never enter Git or a release archive.

## Installation by the AWS operator

For the exact first-install commands, use [AWS_REMOTE_COMMANDS.md](AWS_REMOTE_COMMANDS.md). This guide explains the architecture and acceptance requirements; the command sheet preserves existing services and refuses to reuse an existing installation directory.

Use `/opt/wallet-connectors-mcp/runtime` for the reviewed public source checkout and a private virtual environment at `/opt/wallet-connectors-mcp/venv`. Install `requirements-oauth.txt` into that environment. Keep runtime code root-owned and non-writable by service users.

Create separate system users `wallet-mcp-age`, `wallet-mcp-identity` and `wallet-mcp-oauth`, without login shells. For each of `age`, `identity`, and `oauth` create `/opt/wallet-connectors-mcp/private/<purpose>` and `/var/lib/wallet-connectors-mcp/<purpose>` owned by its service user, mode 0700. For age/identity install the generated `remote.json` and `service.env`, plus the corresponding downloaded `bridge-client.json`, mode 0600. For OAuth install the completed `oauth.json`, mode 0600. Each directory belongs only to its own service user; the MCP users must not read the OAuth signing key or SMTP password. Parent directories must allow traversal by these users without exposing private sibling directories. State and encryption keys remain separate and persistent; do not rotate or delete them during an ordinary update.

Install `deploy/aws/wallet-connectors-mcp@.service` and `deploy/aws/wallet-connectors-oauth.service` into `/etc/systemd/system/`. Review paths and ownership, then `sudo systemctl daemon-reload`. Start only `wallet-connectors-oauth`, `wallet-connectors-mcp@age` and `wallet-connectors-mcp@identity`, checking their journal and loopback listeners before enabling them at boot. No existing unit needs restarting.

Create the DNS A record for the actual AWS public IP. Once it resolves, install the HTTP-only vhost from `deploy/aws/mcp.http.conf`, test Nginx, reload, and obtain TLS using the existing Certbot Nginx installation for this domain. Then replace this domain's vhost with `deploy/aws/mcp.https.conf`; verify certificate paths, run `sudo nginx -t`, and reload. Enable only one vhost for this name. Keep ports 5090/5091/5092 private. The OAuth launcher trusts forwarded protocol/IP only from its loopback reverse proxy; Nginx overwrites those headers. Do not expose that listener directly. Verify Certbot renewal with its dry run.

The TLS vhost belongs in Nginx's http context because it defines a rate-limit zone. It preserves complete prefixed URIs and routes both OAuth protected-resource metadata paths. Access logs are disabled to avoid recording verification links; review upstream logging separately.

## Acceptance and rollout

OAuth metadata `/.well-known/oauth-authorization-server/oauth` must advertise that exact issuer and HTTPS authorization/token/JWKS endpoints. JWKS must contain public RSA material only.

Public protected-resource metadata for each resource must return 200 and advertise its exact resource URL and the issuer `https://mcp.openid4vc-hub.com/oauth`. An unauthenticated MCP POST must return 401 with the correct metadata challenge. Confirm valid OAuth authorization from each intended host; reject wrong audience, wrong scope, unlisted clients and tokens intended for the other purpose. Exercise email delivery, expiry and five-attempt lockout, consent refusal, PKCE failure, single-use codes, confidential-client authentication where configured, rotating refresh tokens and family revocation after replay. Test the CSRF-protected disconnect operation; existing access tokens expire within ten minutes.

Complete real Wallet success, refusal and expiry flows for age and explicitly selected identity attributes, including portrait when present. Check browser callbacks and static assets beneath each prefix, cross-user isolation, and absence of unselected identity data in tool results. Only then add the remote resources to public guides and registry metadata.

Each Bridge web client is shared by the OAuth users calling that service. Free is not a per-ChatGPT-user allowance: 100 monthly / 10 daily checks follow Bridge accounting, and clients on the same callback hostname can share the Free budget. Pro requires confirmed live Stripe activation for the Bridge application; its existing JSON remains valid. MCP creates no subscriptions or paid rights.

Encrypted session records expire logically and are purged during subsequent accesses. An idle database can retain expired ciphertext until accessed; do not promise a physical deletion deadline or disable state encryption.

Rollback: stop only the three new OAuth/MCP services and disable this domain's new vhost after a successful Nginx check. Preserve private configuration, keys and state. No Hub/Bridge database migration, issuer change or key rotation is part of this deployment.

## Data and operations

OAuth emails are not stored in plaintext: the database stores a keyed email hash and random subject. The SMTP provider receives the email destination. Account pseudonyms remain until operator deletion; time-limited protocol records are purged during subsequent accesses, not by a background timer. Review this account retention and email-provider processing against public privacy terms before launch. There is no self-service account deletion or billing-account linkage in this alpha.

The session secret also keys account email hashes: changing it without a deliberate migration creates different account references. Signing-key rotation, password recovery and account recovery are not automated. Never delete or regenerate private state as a routine deployment step. Back up configuration and state privately under the operator's retention policy.

## Public precheck — 14 December 2026

The operator created `mcp.openid4vc-hub.com`, resolving to `13.37.102.196`, and installed its certificate through Certbot (expiry 14 March 2027). A subsequent external check verifies TLS successfully; OAuth metadata still returns 404 with the bootstrap vhost. The Bridge documentation pull reached `9b0a34c`. The two web clients `wallet-connectors-mcp-age` and `wallet-connectors-mcp-identity` were created through the authenticated administration UI and set to Free, sharing the callback-hostname budget. Their private JSONs stay outside Git. This is partial rollout evidence: the OAuth/MCP processes, SMTP, final proxy routing and real Wallet journey remain unconfirmed. No SSH/AWS shell was used by the agent.
