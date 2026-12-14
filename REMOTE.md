# ChatGPT web — remote MCP service 0.3.3 alpha

## Identity support — 0.2.0 alpha

See [identity setup, explicit attributes and portrait](CONNECTOR_GUIDE.md#identity-support--020-alpha-13-december-2026). Native and remote 0.2.0 add a separate identity instance; the age-specific instructions below remain applicable to age instances only. Do not describe the old published age endpoint as supporting identity before deployment.


## Browser redirect compatibility — 0.3.3

Chromium can apply CSP form-action to redirects following a form POST. The
consent page now allows only its own origin and the origin of the exact callback
validated by Authlib for the current client. An invalid or foreign callback is
still rejected and never reflected in CSP. Login/account pages keep self-only
form submission. Wallet verification pages similarly allow their configured
Bridge issuer, whose endpoints the connector validates against that issuer.
No wildcard destination, CSRF bypass or arbitrary redirect is introduced.
This fixes the apparent inactivity after consenting and the following redirect
to the Bridge for Wallet verification. Native sources are fixed; old published
native bundles remain immutable and await their patch release.

## Browser form compatibility — 0.3.2

OAuth and verification form pages use `Referrer-Policy: same-origin`: real
same-origin HTML form submissions retain their Origin header, while no referrer
is shared on cross-origin navigation to ChatGPT or the Bridge. The old
`no-referrer` policy could turn form POST Origin into `null`, which our origin
protection correctly rejects with 403. Exact Origin checks, browser cookies,
CSRF validation, PKCE, issuer identification and token validation remain in place.
Null and foreign Origins are still rejected. The source fix also covers the
native browser companion; older immutable native archives remain unpatched.

## Bridge JSON compatibility — introduced in 0.3.1

The live Bridge exports standard identity clients with
`"verification_purpose": "identity"`. The connector accepts that official label
and normalizes it internally to `pid`. Existing `pid` files remain supported;
identity still requires `openid profile`, and age requires its separate purpose
and scope. Downloaded private JSON files are not edited. This fix is included
in remote 0.3.2; previously published archives remain immutable.

Native source loading is fixed too. The older native 0.2.0 archives and Claude
wrapper 0.1.0 are unchanged; until their next release, an identity JSON used with
those archives must use `pid` for this field (keeping every other field intact).

## Deployment status and architecture

Version 0.3.3 alpha prepares a **Flask/Authlib OAuth authorization server** with
email-code login, separate from the existing OIDC Bridge. No Keycloak is needed.
Deployment, real email delivery and ChatGPT/Codex/Wallet interoperability remain
to be validated. No production endpoint or directory approval is claimed.

See [the operator AWS guide](deploy/AWS_REMOTE_MCP.md). One planned domain,
`mcp.openid4vc-hub.com`, serves three isolated loopback processes:

| Service | Public path | Local port |
| --- | --- | --- |
| OAuth issuer | `/oauth` | 5092 |
| Age resource | `/age/mcp` | 5090 |
| Identity resource | `/identity/mcp` | 5091 |

Age and identity have different OAuth clients, scopes, audiences, Bridge web
clients, Unix users and encrypted state. `base_path` is optional and preserves
compatibility with the old root layout. Native desktop packages remain 0.2.0.

The OAuth server uses Authlib authorization-code grants with mandatory PKCE S256,
exact preconfigured agent callbacks and explicit consent. Users verify their
email with a six-digit code, valid ten minutes with five attempts. Sending is
limited to three codes per address per ten minutes; the reverse proxy and
application also limit requests. SMTP requires authenticated TLS. No real email
is sent by the test suite or the offline deployment generator.

RS256 access tokens last ten minutes and include the exact MCP resource audience,
client ID and purpose scope. Opaque refresh tokens rotate on every use, have a
fixed thirty-day family expiry, and are stored only as SHA-256 hashes. Reuse of a
consumed refresh token revokes its whole family. A wrong client/resource does not
consume another client's token. Public PKCE clients and preconfigured confidential
clients (Basic or POST secret authentication) are supported. Confidential secrets
are hashed in the OAuth configuration; generated originals are only in a separate
private operator file. There is no dynamic client registration or CIMD support.
A host must support a predefined OAuth client; verify its current interface.

Login confirms access to an email address, **not age, identity or payment**.
Authenticated users must separately approve each Wallet check. Native and remote
results remain minimal; no Wallet credential or Bridge token is relayed to the
model. Users receive random persistent OAuth subjects; account email references
are keyed hashes, not plaintext emails. The SMTP provider necessarily receives
the destination and the email. Accounts do not inherit Bridge owner/billing rights.

OAuth state is a private local SQLite database. Authorization codes last two
minutes and are atomically single-use; OTPs, codes, rate-limit entries and refresh
records are purged on later requests after expiry. User pseudonyms persist until
operator deletion. Browser sessions last thirty minutes. Keep the RSA key and
session/HMAC secret stable and private; an update must not regenerate them.
`POST /oauth/disconnect` with the browser CSRF token revokes the user's refresh
connections; logout alone clears only the browser session. Already issued access
tokens remain usable until their ten-minute expiry.

MCP caller state is independently encrypted and expires logically after fifteen
minutes of inactivity, with deletion on subsequent operations. Idle expired
ciphertext remains until accessed; no background purge or physical deletion
promise is made. Each Wallet transaction expires within five minutes. Per-owner
limits remain three pending checks and ten starts/minute, preserved across restart.
One process per service on one host is supported; do not put SQLite on NFS or
advertise horizontal scaling. No Hub/Bridge database access or migration is used.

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

## Configure and deploy

Follow [deploy/AWS_REMOTE_MCP.md](deploy/AWS_REMOTE_MCP.md) for private generation,
SMTP, the two Bridge **web** clients, three service units, DNS/TLS and acceptance
checks. It is the deployment procedure for this version. Old Keycloak and
root-layout files under `deploy/` are historical external-provider examples,
not the selected AWS architecture. Do not mix their issuer or paths with the
new configuration.

After deployment and successful checks, configure each host with the intended
`/age/mcp` or `/identity/mcp` URL, OAuth and its preconfigured client ID (and its
private secret only for confidential clients). Use only the exact callback shown
by that host. Successful OAuth login alone does not establish a Wallet result.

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
