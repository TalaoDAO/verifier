# Official MCP Registry publication

Status: version 0.2.0 confirmed active in the official MCP Registry on 13 December 2026.

The entry is `io.github.TalaoDAO/wallet-connectors-mcp`, version `0.2.0`.
It is separate from the historical `com.wallet-connectors/wallet-verifier-mcp`
entry that refers to Wallet4Agent and an obsolete hosted URL. Do not overwrite or
restore that remote URL. The Glama correction request remains separate.

The Registry supports MCPB packages hosted by GitHub Releases. Before publishing,
release `mcp-v0.2.0` must expose the exact MCPB bytes/hash in `server.json`.
The local bundle is macOS-only. The Registry hosts metadata, not our artifacts.
There is no hosted endpoint in this entry. Remote service publication requires a
separate real HTTPS deployment and OAuth/Wallet validation.

## Publish with GitHub Actions

Push the reviewed commit to the default `master` branch, then open Actions →
**Publish Wallet Connectors MCP** → Run workflow. By default this creates/verifies
the GitHub prerelease only. Select **Publish to the official MCP Registry** to
also publish the metadata after the release succeeds. Run only on `master`.
The workflow uses repository-scoped GitHub OIDC for the organization namespace,
not a stored PAT or a signing key. Registry publication needs the job's explicit
`id-token: write` permission; GitHub release upload uses `contents: write` in a
separate job. No deployment, Wallet request, email or payment is performed.
A release asset with different bytes must never be overwritten; use a new version.

For manual publication, install a current official `mcp-publisher` (the legacy
1.0.0 CLI lacks current validation support), validate `server.json`, authenticate
for the correct namespace, then publish. Interactive GitHub device login currently
does not grant organization namespaces; use GitHub Actions OIDC or an organization
owner's minimally scoped token according to the official documentation. Do not
paste tokens into chat, source control or command logs.

After publication, verify the record using the Registry's read-only API:
`https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.TalaoDAO/wallet-connectors-mcp`.
Confirm the name, version, repository, MCPB URL and hash, and no `remotes` entry.
A catalogue may import it later; publication is not certification or host approval.

## Other directories

See [CLAUDE_PLUGIN.md](CLAUDE_PLUGIN.md) for the prepared Claude Code plugin and submission path.

- Glama: ask support to unlink the legacy Wallet4Agent repository, tools and URL;
  use this public repository as the current source.
- Claude: current directory submission accepts remote servers or plugins. Local
  MCPB-only directory submissions are deprecated. Prepare a plugin and real host
  installation/Wallet evidence before claiming it is ready for directory review.
- OpenAI: prepare a separate desktop-only plugin package or deploy/test the remote
  server before submission. This MCPB is not an OpenAI plugin ZIP. Submission may
  require business verification and accepting directory terms by the operator.
- MCP.so: its current listed submission is paid; no purchase is included here.

References, checked 13 December 2026:
- https://github.com/modelcontextprotocol/registry/blob/main/docs/modelcontextprotocol-io/package-types.mdx
- https://github.com/modelcontextprotocol/registry/blob/main/docs/modelcontextprotocol-io/github-actions.mdx
- https://github.com/modelcontextprotocol/registry/blob/main/docs/modelcontextprotocol-io/authentication.mdx
- https://claude.com/docs/connectors/building/submission
- https://developers.openai.com/plugins/deploy/submission
