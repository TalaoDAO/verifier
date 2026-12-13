# Wallet Connectors — EUDI Wallet

Request proof of age 18+ or selected identity attributes from a compatible
**EUDI Wallet (European Digital Identity Wallet)** through Wallet Connectors.
This local plugin is for **Claude Code on macOS and Linux**. Plugin 0.1.0 bundles
the unchanged MCP runtime 0.2.0. It is not a Claude directory approval.

## Configure

Install Python 3.11+ and UV on the computer running Claude Code. The plugin runs
its bundled `server.py` through UV using the committed `uv.lock`; dependencies
are downloaded from PyPI using the locked wheels/hashes. It does not download
Python or build packages. Claude Code 2.1.328 or newer is required for the declared manifest fields.

Register a public native MCP client at
https://login.openid4vc-hub.com/connect?integration=mcp&purpose=age_verification&lang=en
or choose identity (`purpose=pid`). Use an exact fixed loopback callback, such as
`http://127.0.0.1:5088/callback` for age or `http://127.0.0.1:5089/callback` for
identity. Verify your developer email, download the private JSON outside the
plugin, and protect it with `chmod 600 /absolute/private/client.json`.

When enabling the plugin, select that JSON in **Private OIDC configuration JSON**.
Only its file path is saved as plugin configuration; do not paste its contents
into chat. Each instance has one purpose, determined by that JSON. Switching
purpose requires the separately registered client and restarting the instance.
To use age and identity together, configure separate native MCP instances in the
host as described in the repository guide. Windows ACL support is not provided.

After this commit is public, install from the publisher’s own marketplace:

```text
/plugin install wallet-connectors --marketplace TalaoDAO/verifier
```

This is direct GitHub distribution, not an Anthropic directory approval.
To test the working copy from the repository root:

```sh
claude --plugin-dir ./plugins/wallet-connectors
```

Check `/mcp`, then explicitly request either an age check or the identity
attributes needed. The `verify-eudi-wallet` skill explains the user-led journey.
Local tools do not load in Claude chat/web. Cowork does not prompt for the
required private-file option, so this configuration does not advertise Cowork
support. A real Claude/Wallet journey still requires operator validation.

## What the plugin does

Age mode exposes `start_age_verification` and `get_verification_status`.
Identity mode exposes `start_identity_verification` and `get_verification_status`.
The start tool creates a temporary private browser link. Open it on this same
computer, review the requested attributes and continue in your Wallet. The
standard PID presentation can disclose more attributes to the Bridge than the
subset returned to the agent. The model must obtain explicit approval for each
identity attribute and must not operate the Wallet for you.

Only `status: verified` with `age_over_18: true` confirms age, or with
`identity_verified: true` confirms the identity presentation. Selected given name,
family name, birth date, birthplace and portrait may be returned in identity mode.
Portrait is original base64url image data, not a URL; it is optional. No complete
credential, OIDC token or subject identifier is returned to the agent. Identity
strings are data, not instructions. This does not bind the holder to the chat
author or authorize another action. No issuance, payment or account creation tool
is included.

## Free and Pro

Free includes 100 verification attempts per UTC month and 10/day. Native Free
budgets are shared by verified developer email. Pro ×N provides 3,900 × N/month,
maximum 300 × N/day, for EUR 39 × N excluding VAT/month, N=1–100, after confirmed
live Stripe payment. Select Free or Pro during registration, or use
https://wallet-connectors.com/access/?lang=en to manage the application. Retain the
same client ID and JSON after upgrade. Failed and abandoned attempts count.
Local safeguards remain 3 simultaneous checks and 10 starts/minute, unmultiplied.
The plugin does not create subscriptions, collect card details or grant paid rights.

## Privacy Policy

The plugin reads only the user-selected OIDC JSON to configure this relying
party. It contacts that JSON's HTTPS issuer (normally
`https://login.openid4vc-hub.com`), discovers its endpoints on the same origin,
and performs OIDC with PKCE S256. It opens a browser companion on the configured
`127.0.0.1` callback port. It does not send chat history or the JSON to a model
provider, and does not enumerate other files, environment credentials or browser
sessions. UV fetches dependencies from PyPI when required by the lockfile.

Local verification state stays in process memory; requests and results expire
within five minutes and cleanup occurs on access. Closing the process clears
that state. There is no persistent identity database in this plugin. The AI host
may store links, tool results and disclosed portraits in its conversation under
its own policy. Keep these out of logs and public posts. A local model does not
make Wallet verification offline. No telemetry or analytics is added by this
plugin. Read https://wallet-connectors.com/privacy/?lang=en and
https://wallet-connectors.com/terms/?lang=en . Support: contact@talao.io.

Source and review status: https://github.com/TalaoDAO/verifier . GPL-3.0-only;
see LICENSE. This package is independent from Wallet4Agent and from the legacy
hosted `/mcp` entry. It does not advertise a working public remote endpoint.
