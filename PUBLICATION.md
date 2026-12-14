# Claude Desktop and GPT distribution

## Identity support — 0.2.0 alpha

See [identity setup, explicit attributes and portrait](CONNECTOR_GUIDE.md#identity-support--020-alpha-13-december-2026). Native and remote 0.2.0 add a separate identity instance; the age-specific instructions below remain applicable to age instances only. Do not describe the old published age endpoint as supporting identity before deployment.


Current instructions: 2 December 2026, native 0.2.0 / remote sources 0.2.0 alpha.
Historical validation on 6 November 2026 (connector 0.1.2):
official MCPB CLI manifest validation passed. The 41 existing connector tests
and the additional deterministic/private-file-exclusion bundle test passed.
Tests involving loopback ran outside the socket-restricted sandbox. No submission,
marketplace approval or real Desktop/Wallet interoperability is claimed.

## Claude Desktop: local MCPB

The published native 0.2.0 archives are immutable. Use `build_mcpb(output)`
from `build.py` with a new output path/version for a future native release.
`python3 build.py` now builds only remote 0.3.3 sources. The additional
`releases/eudi-wallet-age-mcp-0.2.0.mcpb` is a ZIP with its manifest at the root.
Its explicit allowlist excludes private configuration, state, test fixtures,
virtual environments and the hosted demonstration adapter. The normal source
ZIP remains available for manual installation and Codex.

This bundle uses MCPB 0.4 `server.type=uv`: a compatible Desktop host installs
Python and the declared dependencies through UV. Network access is needed on
first installation. Confirm UV-runtime support in the installed Claude Desktop
version; this is not a self-contained/offline Python distribution.

The initial declared platform is macOS. Windows remains pending proper private
file ACL handling: the existing loader requires Unix 0600 permissions. No
permission check is weakened by packaging. Linux is not declared for this
Claude Desktop bundle; the manual stdio recipe remains separate.

1. Register a public MCP age client at
   https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=fr
   with exact callback `http://127.0.0.1:5088/callback`.
2. Download the configuration JSON to a private location outside the bundle.
   Run `chmod 600 /absolute/path/client.json`. Never upload it as review evidence.
3. In Claude Desktop settings, Extensions, use the advanced/local extension
   installation action to select the `.mcpb` file. Select that JSON in the
   extension's **OIDC client configuration** file picker.
4. Enable the extension. Check that both documented tools appear. Avoid another
   running connector on the same port. Open returned links on this computer.
5. Run the README manual Wallet scenario, plus refusal, expiry and unknown handle.
   Save sanitized results and a video before requesting directory review.

Before directory submission: validate the bundle using the current official
MCPB CLI (`mcpb validate manifest.json`), test clean installation on macOS,
confirm dependency resolution, supply product icon/screenshots, public support,
privacy and terms URLs, and a reviewer Wallet setup. Do not invent credentials,
certification, an age proof or successful manual tests. The manifest is a
preparation artifact; external-service privacy URLs now point to Wallet Connectors; provider contracts
and deployment conditions still require review before submission. Follow Anthropic's current submission
flow; installing a local file does not list it in the directory.

## GPT agents: three distinct execution targets

- **Codex or a locally hosted GPT agent with MCP stdio:** use the existing
  `server.py --config /private/client.json` command and interpreter from
  INTEGRATIONS.md. The agent application owns the model/API credentials; this
  connector requires no OpenAI key. Browser links must open on the same machine.
- **ChatGPT Desktop:** OpenAI now documents a desktop-only plugin submission
  route for local MCP servers. This needs a separate OpenAI plugin package and
  local launch/configuration onboarding; the Claude MCPB is not that package.
  That OpenAI package is not supplied or submitted by this preparation.
- **ChatGPT web or cloud agents using remote MCP:** provide an independent
  HTTPS Streamable HTTP MCP service with caller authentication and server-side
  ownership, temporary shared state and a browser callback registered for that
  service. Preserve the two-tool contract and reuse OIDC validation. Authenticate
  the agent caller separately from the Wallet age-proof flow. Never accept a
  model-supplied owner or expose the demo worker's private operations. A remote
  service has a separate alpha implementation described in REMOTE.md; it is not
  part of the MCPB. Do not use the loopback companion URL
  or the event demo homepage as a remote MCP endpoint.

For the remote service, validate isolation between two callers, callback/browser
binding, cross-owner status denial, replay/expiry, consent and privacy before
production and marketplace review. Hosting and remote authentication are a
separate implementation, not a change to the bridge's identity or trust rules.

## Official references

- MCPB manifest and UV runtime: https://github.com/anthropics/mcpb/blob/main/MANIFEST.md
- Desktop bundles: https://www.anthropic.com/research/desktop-extensions
- Claude publication: https://claude.com/resources/articles/build-plugins-for-claude
- OpenAI desktop-only route: https://developers.openai.com/plugins/deploy/desktop-only
- OpenAI publication: https://developers.openai.com/plugins/deploy/submission

Remote implementation and AWS prerequisites: see **REMOTE.md**. Local LLM hosts
can use the native stdio command when they support MCP and tool calling.

## Legal metadata update — 11 November 2026

Native connector 0.1.3 alpha / remote sources 0.1.1 alpha update legal links and
explanations only. Historical 0.1.2 / 0.1.0 packages and the earlier 6 November
validation record are retained. The downloads at that date were 0.1.3 `.zip` / `.mcpb`
and remote 0.1.1 `.zip`. Those archived build instructions describe the historical packages. The current
`python3 build.py` command builds only remote 0.3.3 and preserves published 0.2.0 archives.
The MCPB 0.4 manifest uses the official `privacy_policies` array; terms are linked
in `long_description`, not an invented manifest field. The generic connector
has no model provider of its own: host policies are explained rather than treating
Talao Events' OpenAI processing as part of every installation.
No new marketplace submission, AWS deployment or Wallet interoperability claim.

## Glama — Wallet Connectors listing

See [GLAMA.md](GLAMA.md) for the ownership JSON, age-only listing descriptions,
legal/support URLs and operator verification. The observed `wallet-verifier-mcp`
listing references Wallet4Agent's repository and `create_account`; it must not
be treated as an accurate listing of this connector. The Hub provides
`/.well-known/glama.json` after deployment. The listed server's actual domain
and Glama account email must match before ownership can be confirmed. No claim
or remote listing update was performed by preparing these files.

## Quota documentation release — 2 December 2026

Current distributions: **native 0.2.0 alpha** (`.zip` and `.mcpb`) and **remote
0.2.0 alpha** (`.zip`). They document Pro 3,900 attempts/month per unit at
EUR 39 excluding VAT/month per unit, multiplier 1–100, and the separate daily,
concurrency and connector safeguards. Pro ×3 is 11,700/month at EUR 117 excluding
VAT/month; activation requires confirmed live payment. See README.md and REMOTE.md.
Previous archives are preserved; the subscription/quota runtime is unchanged.
The existing private event-demo worker version is independent and unchanged.
No deployment, directory submission or real paid MCP/Wallet validation is claimed.

## Remote OAuth candidate — 0.3.3 alpha (14 December 2026)

The operator-selected hostname is `mcp.openid4vc-hub.com`. This candidate uses
Flask/Authlib with email-code login and separate `/age/mcp` and `/identity/mcp`
resources. Follow [AWS first-install commands](deploy/AWS_REMOTE_COMMANDS.md) and
[architecture/acceptance](deploy/AWS_REMOTE_MCP.md). DNS and the bootstrap TLS certificate are verified. OAuth metadata still
returns 404; no deployed OAuth or Wallet journey is claimed. Do not add these remote URLs to the MCP Registry or directory
listings yet. The existing native 0.2.0 registry entry and immutable release assets
remain valid. Building the new source ZIP does not publish or deploy it.

Remote 0.3.1 introduced the fix for the official Bridge identity JSON label (`identity`) while
retaining the internal `pid` purpose. The private downloaded files are unchanged.
Older 0.3.0 and native archives are preserved; the current source ZIP is rebuilt
under its new patch version.

Remote 0.3.2 fixes HTML form submissions rejected as Origin null by changing
the form-page referrer policy to same-origin. Origin and CSRF checks stay strict.

Remote 0.3.3 permits the validated OAuth callback origin in the consent form's
CSP, and the configured Bridge issuer in verification form CSP. All other
origins remain restricted. This addresses Chromium's redirect checks after POST.
