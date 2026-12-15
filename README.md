# Wallet Connectors hosted MCP

Local candidate **0.3.4**, 2026-12-15. The hosted MCP/OAuth service is retained.
Downloadable desktop/stdio plugins and the Claude Code wrapper are withdrawn.
No new plugin publication or directory submission is planned. Previously published
GitHub releases and registry records are historical; this local cleanup does not delete them.

Use [REMOTE.md](REMOTE.md) and [the AWS operator guide](deploy/AWS_REMOTE_COMMANDS.md)
for the existing hosted service. Its current backend remains the OIDC Bridge.
Moving verification and issuance to the Hub Custom APIs is planned, not implemented.

The operator confirmed AWS 0.3.3; a real age Wallet journey returned verified with
age_over_18=true on 2026-12-14. Identity end-to-end acceptance has not been confirmed.
The two personal ChatGPT plugins were uninstalled on 2026-12-15.
No AWS runtime, private configuration, OAuth keys, Bridge clients or quota was changed.

Shared tool, OIDC, service and test support modules are retained because the hosted
server still depends on them. Native package manifests, launchers, archives and
publication workflow have been removed from the current working tree. Git history remains.
