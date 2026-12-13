# Glama listing — Wallet Connectors

## Identity support — 0.2.0 alpha

See [identity setup, explicit attributes and portrait](CONNECTOR_GUIDE.md#identity-support--020-alpha-13-december-2026). Native and remote 0.2.0 add a separate identity instance; the age-specific instructions below remain applicable to age instances only. Do not describe the old published age endpoint as supporting identity before deployment.


Prepared 25 November 2026. This dossier concerns the **Wallet Connectors age
verification connector**, not Wallet4Agent. No Glama account was accessed, no
listing claimed/edited and no remote service deployed by this preparation.

## Ownership file

After deploying/restarting the Hub, the public URL is:

https://wallet-connectors.com/.well-known/glama.json

```json
{
  "$schema": "https://glama.ai/mcp/schemas/connector.json",
  "maintainers": [{"email": "contact@talao.io"}]
}
```

The email is already public. It is not a token or API key. According to the
[Glama listing FAQ](https://glama.ai/mcp/connectors/com.wallet-connectors/wallet-verifier-mcp),
it must match the account's email and the file must be served on the **domain of
the listed MCP server**. Publishing it on the marketing site does not automatically
claim a server hosted on another domain. Do not put a Hub/bridge secret in it.

1. Sign into the intended Glama account and verify its email is `contact@talao.io`.
2. Inspect the actual endpoint/domain associated with the existing listing.
3. If it is Wallet4Agent (`wallet4agent.com` / `TalaoDAO/connectors`), keep that
   service's identity separate. Request correction of the mixed listing or create
   a distinct Wallet Connectors entry. Do not rename a working Wallet4Agent server
   into an age connector or change its tools to satisfy the directory.
4. For a Wallet Connectors entry, use the correct real endpoint or local package
   according to the directory's supported formats. If the remote MCP hostname
   differs from wallet-connectors.com, publish the same minimal ownership file on
   that hostname through its own deployment. This Hub route does not modify it.
5. Verify ownership using Glama's claim action, then review/save the listing below.
   Do not report success until Glama confirms ownership and the corrected public
   page has been checked.

A GET of the JSON confirms only that it is available, not that a Glama account
has verified it. Domain-control verification is not a security certification.

## Listing content to use

**Display name:** Wallet Connectors — EUDI Wallet Age Verification

**Operator:** WEB3 DIGITAL WALLET (Talao)

**English description:**

> Request proof that a user is 18 or over from a compatible EUDI Wallet through
> Wallet Connectors. The user reviews and approves the presentation in their own
> Wallet. The assistant receives a verification status and, only after success,
> age_over_18=true. The connector does not return the holder's name, date of birth,
> credential or OIDC tokens. It uses Wallet Connectors' OIDC bridge; cryptographic
> verification is performed behind that bridge. The result does not identify the
> person, bind the Wallet holder to the chat author or authorize a business action.

**French description:**

> Demandez une preuve de majorité 18+ depuis un EUDI Wallet compatible avec
> Wallet Connectors. L'utilisateur examine et autorise la présentation dans son
> Wallet. L'assistant reçoit un statut puis, seulement après succès,
> age_over_18=true, sans nom, date de naissance, credential ou token OIDC. Le
> connecteur utilise le bridge OIDC Wallet Connectors ; la vérification
> cryptographique est effectuée derrière ce bridge. Le résultat n'identifie pas
> la personne, ne lie pas le titulaire du Wallet à l'auteur de la conversation
> et n'autorise pas à lui seul une opération métier.

**Public tools:**

| Tool | Function |
| --- | --- |
| `start_age_verification` | After user approval, create a temporary verification and return its private browser link. No age result is established by creation. |
| `get_verification_status` | Check the initial verification ID; only `verified` with `age_over_18: true` confirms proof. Poll no faster than every three seconds. |

Do not list `create_account`, DID generation, data wallets, credential issuance,
blockchain operations or generic identity verification for this age-only connector.
Use verification/security/privacy categories where offered, rather than describing
this connector as a blockchain application. Preserve any assigned directory ID
until the correction/new-entry decision has been made.

## Product and legal links

- Product: https://wallet-connectors.com/integrations/mcp/?lang=en
- Website: https://wallet-connectors.com/
- Integration guide: https://wallet-connectors.com/api/docs/bridge.html#811-ai-agents-mcp-age-verification
- Privacy: https://wallet-connectors.com/privacy/?lang=en
- Terms: https://wallet-connectors.com/terms/?lang=en
- Support: contact@talao.io (also published on the product/legal pages)
- Repository: https://github.com/TalaoDAO/verifier
- Source subdirectory: ``

Verify repository visibility/access for the reviewer; do not substitute
`TalaoDAO/connectors`, which is Wallet4Agent's separate repository.

## Installation and availability claims

- Native connector 0.2.0 alpha: local MCP **stdio**; a compatible host starts the
  Python process. A local browser companion is not an HTTP MCP server.
- Claude Desktop macOS: MCPB distribution. Other local MCP hosts use the native
  source ZIP and the documented Python command. Local model inference does not
  remove the bridge/Wallet network requirement.
- Remote service sources 0.2.0 alpha: separate **Streamable HTTP** implementation,
  requiring actual HTTPS deployment and caller OAuth configuration. The source
  archive's availability is not a live endpoint or a validated ChatGPT integration.
- The Talao Events demo is a website with its own private MCP client/worker;
  its homepage is not a public MCP endpoint for directory installation.

Use current deployment evidence to set the transport and endpoint in Glama.
Do not infer a healthy MCP service, Wallet interoperability or certification from
an HTTP 200, package download, old directory scan or the presence of this JSON.
The native connector itself has no model provider and does not transmit chat
history; AI-host policies apply to conversations and tool results. The remote
service also authenticates callers and processes temporary technical data as
explained in the linked privacy notice and REMOTE.md.

## Operator verification

```bash
curl -fsS https://wallet-connectors.com/.well-known/glama.json
```

Expected response: the minimal JSON above, HTTP 200 and application/json without
admin authentication. The route is static public metadata; it does not expose
secrets, change an OAuth client, invoke a tool, contact Glama or require a DB
migration. After claiming/correcting the entry, manually compare the repository,
real transport, endpoint and two-tool inventory with the published service.

## Hosted plans for the listing — 2 December 2026

The connector is free software; hosted verification follows the published plans.
Free: 100 attempts/month and 10/day. Pro ×N: 3,900 × N/month and 300 × N/day for
EUR 39 excluding VAT × N/month, N integer 1–100. Pro ×3: 11,700/month at EUR 117
excluding VAT/month. Payment must be confirmed before activation. Native limits
of 3 pending checks/10 starts per minute still apply; remote limits are per caller,
with a shared dedicated bridge-client budget. Do not promise multiplied technical
concurrency or a separate paid budget to every remote user. Link to the current
pricing and My Account pages rather than embedding obsolete 3,000-attempt quotas.
