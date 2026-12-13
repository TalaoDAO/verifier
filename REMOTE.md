# ChatGPT web — remote MCP service 0.2.0 alpha

## Identity support — 0.2.0 alpha

See [identity setup, explicit attributes and portrait](CONNECTOR_GUIDE.md#identity-support--020-alpha-13-december-2026). Native and remote 0.2.0 add a separate identity instance; the age-specific instructions below remain applicable to age instances only. Do not describe the old published age endpoint as supporting identity before deployment.


Local implementation, 6 November 2026. This is an independent service, not a Hub
blueprint or a public version of the event demo worker. Deployment, Keycloak
setup, actual ChatGPT/Wallet interoperability and directory approval remain
unconfirmed. No public service URL is claimed by these example hostnames.

## Architecture and prerequisites

ChatGPT authenticates the connecting user through a **separate OAuth provider**
(Keycloak setup below). The MCP server validates each RS256 access token against
that provider's configured JWKS, issuer, `/mcp` audience, permitted client IDs,
expiry, access-token type and `age:verify` scope. An OIDC bridge ID Token cannot
serve as the MCP access token. No OpenAI key is needed by this service.

After user approval, `start_age_verification` returns a private HTTPS browser
link. The browser requests the proof through a dedicated **web age client** of
the bridge. The connector validates the signed OIDC result as in the native
connector; `get_verification_status` returns only the minimal result. Login to
Keycloak does not prove age, and a Wallet proof does not authenticate an account.
The two identities are not merged.

An owner is a keyed pseudonym of OAuth issuer, client and subject. The service
never accepts owner identifiers from tool arguments. Temporary protocol state
and browser return tickets are encrypted; SQLite is private and distinct from
Hub/bridge databases. State expires after 15 minutes of inactivity and expired
rows are deleted on subsequent operations. Verification expiry is at most five
minutes. There is no background purge: idle expired ciphertext remains on disk
until the next operation. No full credential or OIDC token is persisted. The
MCP request necessarily carries an OAuth bearer token, which is never logged or
forwarded to the bridge.

Initial deployment is **one process on one host with a private local filesystem**.
SQLite serializes state updates including OIDC completion; network delays can
reduce throughput. Do not advertise horizontal scaling or put SQLite on NFS.
Per-owner process limits persist across restart: three pending checks and ten
starts/minute. Bridge quotas still apply to the dedicated web client's callback
hostname and can be shared by all remote users. Provision the intended quota
explicitly; do not claim a separate Free budget per ChatGPT user.

## Hosted quota and paid multiplier — 2 December 2026

The remote service's dedicated bridge Client ID carries its subscription. The
service itself does not calculate monthly usage, grant paid access or implement
Stripe billing. Free includes 100 attempts/UTC calendar month, maximum 10/day.
Pro ×N (integer 1–100) provides **3,900 × N attempts/month** and **300 × N/day**
for **EUR 39 excluding VAT × N/month**. Pro ×3 is 11,700/month, 900/day and
EUR 117 excluding VAT/month. Failed and abandoned attempts count; no carryover.
Mid-month changes may have a prorated current-month allowance; usage is preserved.

Choose the offer during the dedicated web client's registration, or manage an
eligible existing application at https://wallet-connectors.com/access/ . A Pro
selection is pending until confirmed live payment and server-side application;
Stripe test does not grant paid access. Keep the same Client ID/configuration.
Do not add a plan, multiplier or billing secret to MCP tool arguments.

The shared service budget does not become a separate subscription for every
ChatGPT user. Pro bridge limits remain 30 concurrent transactions, 120 starts/
minute/client and 60/minute/IP/client, regardless of multiplier. The remote
connector additionally retains **three pending checks and ten starts/minute per
authenticated caller**, including across service restarts. These safeguards are
not increased by Pro. The native connector has the same extra limits per local
process. Plan/provider account availability and actual deployment must be checked
separately; this documentation does not establish a real paid ChatGPT/Wallet test.

## 1. Configure Keycloak (operator prerequisite)

Use a separately operated HTTPS Keycloak instance and realm, not the age bridge
as an OAuth server. This repository does not install Keycloak or create accounts.
Follow the current official [Keycloak MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server).

1. Choose your actual MCP origin and Keycloak realm issuer. The examples use
   `https://mcp.example.com` and `https://auth.example.com/realms/wallet-agents`.
2. Start the deployed Keycloak version with its documented resource-indicator
   support (`--features=resource-indicators` where required). Confirm support in
   your version. An older server without resource handling is not sufficient.
3. Adapt `deploy/keycloak-realm.example.json` before importing it into a **new**
   realm. Replace every `https://mcp.example.com/mcp` with your exact MCP resource
   URL. Do not overwrite an existing realm. The template contains no users,
   passwords or client secrets and keeps public self-registration off.
4. The `wallet-age-resource` bearer-only client has `resource_url` set to that
   URL. `chatgpt-age` uses Authorization Code, mandatory PKCE S256 and the
   `age:verify` scope. Password grant, implicit flow and service accounts are off.
   Its audience mapper adds the resource URL to **access tokens only**. Check the
   deployed Keycloak version's resource-indicator/client-audience settings using
   the official guide; verify that an unregistered resource is rejected.
5. Replace the callback placeholder with the **exact redirect URI displayed in
   ChatGPT's connection management screen**. Do not guess it or add wildcards.
   This is a ChatGPT callback, not the bridge `/callback` described below.
6. In ChatGPT choose a **predefined OAuth client**, where offered, and use
   `chatgpt-age`. It is a public client with no client secret. The server allowlist
   accepts this client ID only. If your ChatGPT interface requires a confidential
   client, configure that authentication method in Keycloak and provide its secret
   only in ChatGPT's private connection settings. Do not put secrets in this repo.
   If that interface only offers CIMD/DCR, configure those using the official
   Keycloak guide and explicitly allow the resulting client ID in remote.json;
   do not open the server to arbitrary client IDs.
7. Confirm OIDC discovery advertises the correct issuer, authorization/token
   endpoints, PKCE S256 and accepted client authentication methods. Create a
   dedicated test user through Keycloak administration and test login/consent.
   Public signup, email delivery, abuse prevention and account recovery must be
   deliberately configured before opening a public registration service.

No account or password is bundled, and no production Keycloak was created by
these instructions. The included realm is a configuration template, not evidence
of a deployed OAuth flow. Keycloak signs access tokens as RS256 (including its
`typ: Bearer` claim); other AS providers must issue `typ: at+jwt` headers or an
explicit Bearer token claim and satisfy the same issuer/audience/scope checks.

## 2. Register a separate bridge web age client

Register **Other OIDC application → Age verification**, with exact callback:

```text
https://YOUR_MCP_HOST/callback
```

Choose the permitted web authentication method (HTTP Basic recommended for a
confidential client), verify the developer contact and download the JSON. Keep
it server-side in `/opt/eudi-age-mcp/bridge-client.json`, mode 0600. Do not reuse
native `http://127.0.0.1:5088/callback` or event-demo `/mcp-demo/callback` clients.
This client is exclusively for the age-proof flow and its normal bridge quotas.

## 3. Install the remote runtime

Extract `eudi-wallet-age-mcp-remote-0.2.0.zip` to a dedicated runtime directory,
or copy the tracked plugin sources, outside the Hub runtime. As an operator,
create a dedicated `eudi-age-mcp` Unix user and private `/opt/eudi-age-mcp` tree:

- `runtime/`: read-only connector code, readable by the service user;
- `venv/`: dedicated Python 3.11+ environment;
- `remote.json`, `bridge-client.json`: service-readable, mode 0600;
- `state/`: service-owned, mode 0700. The service creates its key/SQLite as 0600.

Install `requirements-remote.txt` with that environment's pip. Copy and adapt
`remote.example.json`: public origin, OAuth issuer, JWKS URL from that issuer's
verified discovery, allowed OAuth clients, absolute bridge JSON and state paths.
Never use token-controlled discovery/JWKS URLs. Public and OAuth origins must be
HTTPS. Back up the state encryption key only if retaining pending transactions;
changing it or losing it invalidates encrypted state and browser tickets. No
automatic key replacement/rotation or durable identity store is supplied.

Launch from the runtime directory:

```bash
/opt/eudi-age-mcp/venv/bin/python /opt/eudi-age-mcp/runtime/remote_server.py \
  --config /opt/eudi-age-mcp/remote.json --port 5090
```

The listener binds only `127.0.0.1`. Adapt/install `deploy/eudi-age-mcp.service`
after verifying the files, user and paths. It grants writes only to the private
state directory. No Hub migration, bridge schema change or AWS action is needed
by the code installation itself.

## 4. HTTPS reverse proxy and ChatGPT connection

Provision DNS and a valid TLS certificate for the MCP origin. Adapt
`deploy/remote-nginx.conf` inside its dedicated HTTPS virtual host, including
its HTTP-level rate-limit zone. Preserve Host and disable access logs/cache for
all browser and MCP routes: URLs contain private capabilities and callbacks.
Never record Authorization headers or query strings in upstream observability.
Run Nginx's configuration check before reload; keep any existing domains intact.
The service has no CORS wildcard. Browser pages require its exact public Host and
same-origin POSTs, Secure/HttpOnly cookies and per-browser CSRF confirmation.

Verify the public resource metadata and an unauthenticated request:

```bash
curl -i https://YOUR_MCP_HOST/.well-known/oauth-protected-resource/mcp
curl -i -H 'Accept: application/json, text/event-stream' https://YOUR_MCP_HOST/mcp
```

Metadata must identify `https://YOUR_MCP_HOST/mcp` and your OAuth issuer. The MCP
request must return 401 with a resource-metadata challenge. Then:

1. In ChatGPT's available custom MCP/plugin connection interface, add
   `https://YOUR_MCP_HOST/mcp` with OAuth and the configured client credentials.
2. Complete the dedicated OAuth provider's login/consent. Interface availability
   depends on the ChatGPT account and workspace policies.
3. Check both tools. Ask to verify majority, approve creation and open the private
   HTTPS link. Review and approve the proof in the compatible Wallet.
4. Ask ChatGPT to read the result. Only `verified` plus `age_over_18: true` is
   positive. Refusal, expiry, a different user and forged handles must never be.
5. Test with two OAuth users: one must not retrieve the other's result. Test
   missing/expired/wrong-audience tokens, wrong scope/client, cookie loss,
   duplicated callback, origin rejection and quota limits. Save sanitized evidence.

This service uses a shared MCP resource identity but does not equate the Wallet
holder to the author of the chat. A downstream business application must enforce
its own decision and binding to the intended action on the server.

## 5. Directory publication

A custom connection is not directory approval. Prepare a separate OpenAI plugin
submission with the actual endpoint, product visuals, reviewed support/privacy/
terms URLs and the requested positive/negative test cases and video. Supply a
controlled reviewer OAuth account; arrange legitimate Wallet age-proof testing,
never fabricate an age result or weaken proof validation for review. Follow
[current OpenAI authentication guidance](https://developers.openai.com/plugins/build/auth),
[connection testing](https://developers.openai.com/plugins/deploy/connect-chatgpt)
and [submission requirements](https://developers.openai.com/plugins/deploy/submission).

## Local LLMs

A local model needs a host application that supports **MCP stdio and tool
calling**. Configure that application's MCP server entry with the connector's
Python interpreter, `server.py` and `--config /private/client.json` from the native
ZIP. See INTEGRATIONS.md. If the host cannot speak MCP, its agent runtime needs
an MCP client adapter; adding a URL to the model alone does not provide tool use.

The host launches one native connector process per local owner. Open the returned
loopback link in the browser on that same computer. Docker/remote model servers
must not assume their `127.0.0.1` is the user's browser; keep the MCP companion on
the user's computer or deliberately use the authenticated remote service.

No OpenAI/Anthropic key is needed for local inference. The model can stay local,
but the age bridge and Wallet verification still use network access. The local
model gets only the minimal result; its conversation retention remains governed
by the host's settings. Smaller models may need explicit instructions to call
the tools, show the link and poll. Text generation alone never establishes age.

## Privacy and retention — 11 November 2026

[Privacy FR](https://wallet-connectors.com/privacy/?lang=fr#connecteurs-et-assistants-dintelligence-artificielle) /
[Privacy EN](https://wallet-connectors.com/privacy/?lang=en#artificial-intelligence-connectors-and-assistants),
[Terms FR](https://wallet-connectors.com/terms/?lang=fr) /
[Terms EN](https://wallet-connectors.com/terms/?lang=en).

This authenticated remote server is distinct from both the local stdio connector
and Talao Events. OAuth account references isolate users; age proof does not
identify the conversation author. No live deployment or directory approval is
established. State is encrypted but its fifteen-minute expiry is logical: expired
SQLite rows remain until a subsequent operation. There is no periodic purge.
Add and monitor cleanup before guaranteeing physical deletion or compliance with
the existing seven-day maximum; that commitment is not extended here.

The local connector does not itself transmit conversation history to a model
provider. Its host receives minimal results, temporary references and a private
link and applies its own policies. Local inference does not make Wallet checks
offline. Talao Events separately sends conversation and minimal age status to
OpenAI after explicit agreement. Its Redis conversation expires fifteen minutes
after saving, while its SQLite companion has the same access-triggered deletion
limitation. API `store=False` is not Zero Data Retention. Provider retention,
transfer safeguards and regional configuration must be assessed separately.
No special provider arrangement is claimed by this package.

See [OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data),
[OpenAI plugin privacy requirements](https://developers.openai.com/plugins/plugin-guidelines#privacy)
and [Claude connector privacy](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities).
The host/provider may retain results linked to a conversation or account;
WEB3 DIGITAL WALLET's no-training policy is not a guarantee about every provider.
The customer enforces access server-side, and EUDI transaction-content restrictions
remain unchanged. The general service terms remain organisational; a direct
consumer offering requires an explicit contractual decision.
