# One CLI for agents and automation

Install the v4 Alice executable in a trusted location visible to the agent's
shell. Enroll `agent-default` once. The default requires no product settings.
Use the following as commands in the tool's shell, with an absolute path to
the approved binary if PATH is not controlled.

```sh
export ANB_PROFILE=agent
alice identity current
alice policy check
alice exec --operation github-read
```

Profiles select credentials. A tool that sanitizes its environment can run
`alice --profile agent status` directly. A sandbox may also need explicit access
to the client profile and Bob address. Never mount Bob state or the Human
Keychain into a sandbox.

| Surface and official reference | Example |
|---|---|
| [Codex CLI and Desktop configuration](https://learn.chatgpt.com/docs/config-file/config-reference) | Set `shell_environment_policy.set = { ANB_PROFILE = "agent" }` in the active TOML configuration, or request `alice --profile agent status` directly. |
| [Claude Code settings](https://code.claude.com/docs/en/settings) | Merge `{"env":{"ANB_PROFILE":"agent"}}` into the chosen settings scope. |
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
