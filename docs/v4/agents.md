# One CLI for agents and automation

Install the v4 Alice executable in a trusted location visible to the agent's
shell. Enroll `agent-default` once. The default requires no product settings.
Use the following as commands in the tool's shell, with an absolute path to
the approved binary if PATH is not controlled.

```sh
export ANB_PROFILE=agent
alice identity current
alice policy check
alice status
```

Profiles select credentials. A tool that sanitizes its environment can run
`alice --profile agent status` directly. A sandbox may also need explicit access
to the client profile and Bob address. Never mount Bob state or the Human
Keychain into a sandbox.

| Surface and official reference | Example |
|---|---|
| [Codex CLI and Desktop configuration](https://developers.openai.com/codex/config-reference/) | Request `alice --profile agent status` directly. |
| [Claude Code settings](https://code.claude.com/docs/en/settings) | Ask the shell to run `alice --profile agent status`. |
| [OpenCode shell](https://opencode.ai/docs/tools/) | Run `alice --profile agent list` using the shell tool. |
| [OpenCLI](https://github.com/jackwener/opencli/blob/main/docs/guide/installation.md) | In the surrounding shell or automation run `alice --profile agent status` separately. No OpenCLI flag, browser extension or internal shell facility is assumed. |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference) | Ask its shell tool to run `alice --profile agent exec --operation github-read`. Keep ordinary tool approvals enabled. |
| [Gemini CLI shell](https://geminicli.com/docs/tools/shell/) | Run `alice --profile agent get dev.github-token` with the shell tool. |
| [Cursor Agent terminal](https://cursor.com/docs/agent/terminal) | Run `alice --profile agent audit` in the agent terminal. |
| CI or scripts | Provision a dedicated profile and run `alice --profile ci status` before the workflow. |

For isolation by grant, enroll a separate certificate and change the profile
name. Never grant more rights based on a process name, tool name, inherited
variable or user agent. The same OS user can copy another file credential.
If an approval ticket is returned, give the ticket ID to the operator through
the approved workflow. Do not request the secret, approve it yourself, automate
Touch ID or retry unknown outcomes. No plugin or MCP server is required.

## Deployment profiles and validation

Shared access uses the provisioned agent-default certificate. For dedicated access enroll a new certificate, for example ci, through [operator enrollment](operations.md). Run `alice --profile ci policy check` and compare the exact expected identity and scope. Configure only metadata at first. Grant create separately for reserved scratch prefixes only. A named executor requires its own grant, key scope and optional independent Human approval. The holder cannot grant itself access. Never fall back to v3.

The v4 CLI and mTLS flow are integration-tested with synthetic certificates. A Codex deployment was operator-validated. Other product rows describe generic shell invocations, not vendor-specific end-to-end certification. CI should use a dedicated credential in a protected runner and never make it available to untrusted pull requests.
