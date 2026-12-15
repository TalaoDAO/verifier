> Current status (2026-12-15): hosted server retained, native plugins withdrawn.
> Local candidate 0.3.4; AWS last confirmed 0.3.3. The first-install procedure below
> is historical setup guidance, not an instruction to reinstall the existing service.

# AWS remote MCP 0.3.3 — first installation commands

Prepared 14 December 2026. **Operator procedure, not evidence of deployment.** Read [AWS_REMOTE_MCP.md](AWS_REMOTE_MCP.md) first. Use a reviewed, pushed commit from `TalaoDAO/verifier`. Existing Hub/Bridge services are unchanged.

## 1. Inventory, before changing anything

```sh
sudo systemctl list-units --type=service --state=running
sudo ss -ltnp
sudo nginx -t
getent ahostsv4 mcp.openid4vc-hub.com
```

Confirm ports 5090, 5091 and 5092 are unused and identify the existing Nginx include layout. Create the DNS A record for the actual AWS public IP. Do not copy a private `172.31.*` address into public DNS. Do not add an AAAA record unless IPv6 reaches this server. Keep all existing services and domains intact. If this MCP domain or any target directory already exists, stop this first-install procedure and prepare a reviewed update instead.

## 2. Install the reviewed code and its private environment

The following assumes an Ubuntu/Debian host with Git, Python venv, Nginx and Certbot already available. Set the full reviewed commit from the delivery report; the placeholder is intentionally rejected.

```sh
MCP_COMMIT='REPLACE_WITH_REVIEWED_FULL_COMMIT'
case "$MCP_COMMIT" in ''|*[!0-9a-f]*) printf '%s\n' 'Set the reviewed hexadecimal commit first'; exit 1 ;; esac
[ "${#MCP_COMMIT}" -eq 40 ] || exit 1
[ ! -e /opt/wallet-connectors-mcp ] || exit 1
sudo install -d -o root -g root -m 0755 /opt/wallet-connectors-mcp
sudo git clone https://github.com/TalaoDAO/verifier.git /opt/wallet-connectors-mcp/runtime
sudo git -C /opt/wallet-connectors-mcp/runtime checkout --detach "$MCP_COMMIT"
sudo python3 -m venv /opt/wallet-connectors-mcp/venv
sudo /opt/wallet-connectors-mcp/venv/bin/python -m pip install -r /opt/wallet-connectors-mcp/runtime/requirements-oauth.txt
```

Run the first-install blocks in order and stop on any failed command. Confirm the checkout really matches the reviewed commit before installing dependencies. Root owns code and the virtual environment; service users must not be able to modify them.

## 3. Create isolated users and private paths

Confirm these service-user names do not already belong to another application. This block is for new users only and stops if one already exists.

```sh
for purpose in age identity oauth; do
    if getent passwd "wallet-mcp-$purpose" >/dev/null; then
        printf '%s\n' "Existing user wallet-mcp-$purpose: review before continuing"
        exit 1
    fi
done
sudo install -d -o root -g root -m 0711 /opt/wallet-connectors-mcp/private /var/lib/wallet-connectors-mcp
for purpose in age identity oauth; do
    sudo useradd --system --user-group --no-create-home --home-dir "/var/lib/wallet-connectors-mcp/$purpose" --shell /usr/sbin/nologin "wallet-mcp-$purpose" || exit 1
    sudo install -d -o "wallet-mcp-$purpose" -g "wallet-mcp-$purpose" -m 0700 "/opt/wallet-connectors-mcp/private/$purpose" "/var/lib/wallet-connectors-mcp/$purpose" || exit 1
done
```

## 4. Prepare the private configuration

Use a new private staging directory belonging to the operator. Adapt the path if the operator is not `admin`. No secret should appear in shell arguments, terminal output or Git.

```sh
umask 077
MCP_STAGE=/home/admin/wallet-mcp-setup
[ ! -e "$MCP_STAGE" ] || exit 1
mkdir -m 0700 "$MCP_STAGE"
cp /opt/wallet-connectors-mcp/runtime/deploy/aws/oauth-clients.example.json "$MCP_STAGE/oauth-clients.json"
nano "$MCP_STAGE/oauth-clients.json"
/opt/wallet-connectors-mcp/venv/bin/python /opt/wallet-connectors-mcp/runtime/scripts/prepare_remote_aws.py --clients "$MCP_STAGE/oauth-clients.json" --output "$MCP_STAGE/generated"
nano "$MCP_STAGE/generated/oauth/oauth.json"
```

In the client file, replace the callback placeholders with the exact redirects displayed by the intended ChatGPT, Codex or custom host. Use distinct client IDs for age and identity. Where a host requires a client secret, select its supported method before generation. The original secrets are written only to the separate private `agent-client-secrets.json`; enter them into that host's private connection settings and do not copy this file into runtime or publish it.

In `oauth.json`, complete the actual SMTP TLS host, port, username, password and verified sender. Keep the generated signing key and session secret unchanged. Do not generate configuration again during an update.

Register/download the two Bridge **web** client JSONs through the normal owner flow, with purpose age verification and standard identity, and exact redirects:

- `https://mcp.openid4vc-hub.com/age/callback`
- `https://mcp.openid4vc-hub.com/identity/callback`

Transfer them privately into the staging directory as `age-bridge-client.json` and `identity-bridge-client.json`. Never use the native MCP loopback registration. Verify email as the owner. This step does not authorize an agent to send registration emails or create a subscription.

```sh
for purpose in age identity; do
    sudo install -o "wallet-mcp-$purpose" -g "wallet-mcp-$purpose" -m 0600 "$MCP_STAGE/generated/$purpose/remote.json" "/opt/wallet-connectors-mcp/private/$purpose/remote.json" || exit 1
    sudo install -o "wallet-mcp-$purpose" -g "wallet-mcp-$purpose" -m 0600 "$MCP_STAGE/generated/$purpose/service.env" "/opt/wallet-connectors-mcp/private/$purpose/service.env" || exit 1
    sudo install -o "wallet-mcp-$purpose" -g "wallet-mcp-$purpose" -m 0600 "$MCP_STAGE/$purpose-bridge-client.json" "/opt/wallet-connectors-mcp/private/$purpose/bridge-client.json" || exit 1
done
sudo install -o wallet-mcp-oauth -g wallet-mcp-oauth -m 0600 "$MCP_STAGE/generated/oauth/oauth.json" /opt/wallet-connectors-mcp/private/oauth/oauth.json
```

## 5. Install only the new service units

```sh
sudo install -o root -g root -m 0644 /opt/wallet-connectors-mcp/runtime/deploy/aws/wallet-connectors-mcp@.service /etc/systemd/system/wallet-connectors-mcp@.service
sudo install -o root -g root -m 0644 /opt/wallet-connectors-mcp/runtime/deploy/aws/wallet-connectors-oauth.service /etc/systemd/system/wallet-connectors-oauth.service
sudo systemctl daemon-reload
sudo systemctl start wallet-connectors-oauth.service wallet-connectors-mcp@age.service wallet-connectors-mcp@identity.service
sudo systemctl is-active wallet-connectors-oauth.service wallet-connectors-mcp@age.service wallet-connectors-mcp@identity.service
sudo ss -ltnp
```

Confirm the three listeners bind only `127.0.0.1`. If startup fails, inspect unit status and configuration ownership without printing private JSON. None of the existing Hub, Bridge, admin, website or sandbox services needs restarting. Do not enable the new services until acceptance checks pass.

## 6. DNS and TLS

For hosts using `sites-available` and `sites-enabled`, first verify these target paths are unused. If the server has a different Nginx layout, adapt it rather than creating duplicate server names.

```sh
[ ! -e /etc/nginx/sites-available/wallet-connectors-mcp ] || exit 1
[ ! -e /etc/nginx/sites-enabled/wallet-connectors-mcp ] || exit 1
sudo install -o root -g root -m 0644 /opt/wallet-connectors-mcp/runtime/deploy/aws/mcp.http.conf /etc/nginx/sites-available/wallet-connectors-mcp
sudo ln -s /etc/nginx/sites-available/wallet-connectors-mcp /etc/nginx/sites-enabled/wallet-connectors-mcp
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d mcp.openid4vc-hub.com
sudo certbot certificates
```

Confirm the certificate's actual paths match the HTTPS template. The certificate command may choose a suffixed directory if an old certificate already exists. Review/adapt the template before replacing this new vhost. The `limit_req_zone` directive belongs in the Nginx http context; keep the two metadata routes and all prefixes intact.

```sh
sudo install -o root -g root -m 0644 /opt/wallet-connectors-mcp/runtime/deploy/aws/mcp.https.conf /etc/nginx/sites-available/wallet-connectors-mcp
sudo nginx -t && sudo systemctl reload nginx
sudo certbot renew --dry-run
```

Keep the private staging data under the operator's secure backup/retention policy. Never remove state or keys as part of rollback.

## 7. Public checks and actual host/Wallet acceptance

The following is read-only: it sends no email, creates no verification, uses no account and consumes no Bridge verification quota.

```sh
/opt/wallet-connectors-mcp/venv/bin/python /opt/wallet-connectors-mcp/runtime/scripts/check_remote_public.py
```

Then perform the real connection, email delivery, consent and Wallet positive/negative checks in [AWS_REMOTE_MCP.md](AWS_REMOTE_MCP.md). Record the deployed commit, unit status, public-check result and sanitized host/Wallet outcomes. Metadata success is not a completed ChatGPT connection or proof validation. Once accepted:

```sh
sudo systemctl enable wallet-connectors-oauth.service wallet-connectors-mcp@age.service wallet-connectors-mcp@identity.service
```

## Rollback

Stop only the new MCP/OAuth services. If they were enabled, disable these same three units. Restore or disable only this domain's vhost, validate Nginx, then reload it. Preserve all private files and state for investigation. Do not touch existing application units, databases, issuer keys or certificates for other domains.
