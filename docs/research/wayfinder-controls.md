# What coding-agent controls can observe and enforce

[Compare native controls and independent alternatives](https://github.com/ClemensSchartmueller/jev-guard/issues/217) · 2026-12-20 · Documentation review, no runtime tests.

## Primary clients

| Client | Permission and hook boundary | Execution boundary | Audit evidence |
| --- | --- | --- | --- |
| Claude Code | [PreToolUse](https://code.claude.com/docs/en/hooks) can ask, allow or deny a matching call. Files inserted during prompt construction can reach context without a Read event. | The [Bash sandbox](https://code.claude.com/docs/en/sandboxing) restricts filesystem and network access for covered commands. Check exclusions and whether unsandboxed execution is allowed. | [OpenTelemetry](https://code.claude.com/docs/en/monitoring-usage) supports tool events. Detailed parameters including shell commands are disabled by default. |
| Codex local | [PreToolUse](https://developers.openai.com/codex/hooks) supports denial. Returning unsupported fields such as `continue` causes a reported hook failure and the call proceeds through normal processing. | [Approval policy and sandbox](https://developers.openai.com/codex/concepts/sandboxing) are separate. Workspace-write restricts writes while allowing reads. Automatic approval review can operate inside the same sandbox. | [Configured telemetry](https://developers.openai.com/codex/config-advanced) distinguishes tool decisions and their source from results with duration, success and an output snippet. |
| Antigravity App and CLI | For [native user/workspace hooks](https://antigravity.google/docs/hooks/), exit 0 with `{"decision":"deny"}` blocks. Crashes and timeouts are logged and ignored. Portable plugin hooks have separate version requirements. | [Turbo](https://antigravity.google/docs/learn/permissions-and-unattended-runs/) disables sandboxing and skips most prompts while retaining explicit denials and sensitive browser prompts. | [Self-service Cloud Audit Logs](https://antigravity.google/docs/business/security/) depend on Google Cloud–managed Gemini Enterprise. Local tool argument coverage and correlation to resulting file changes remain unverified. |

## Other surfaces sampled

- [Cursor’s Agents Window hook reference](https://cursor.com/docs/agent/hooks) documents a beforeShellExecution handler and exit 2 to block. The page now uses Grok Build terminology. Applicability to older Cursor versions and other execution surfaces is uncertain.
- [GitHub Copilot](https://docs.github.com/en/copilot/reference/hooks-reference) distinguishes command preToolUse nonzero exits, which deny, from timeouts, which allow processing to continue. The cloud agent does not use permissionRequest.
- [OpenCode](https://opencode.ai/docs/agents) evaluates ordered permission rules with the last match winning. An individual rule alone cannot establish the effective decision.
- For self-hosted applications, [LangChain Deep Agents](https://docs.langchain.com/oss/javascript/deepagents/overview) can interrupt selected tools for review or edits. [OpenHands](https://docs.openhands.dev/openhands/usage/agent-canvas/overview) distinguishes local processes and independently running container, VM or cloud backends. Ending a UI session alone cannot establish backend termination.

## Independent enforcement and policy components

| Component | Evidence and scope |
| --- | --- |
| [Claude Code Damage Control](https://github.com/disler/claude-code-damage-control) (MIT) | Hook scripts check command patterns and file paths. Coverage depends on the client emitting a matching event. |
| [Agent Guard](https://github.com/tkingovr/agent-guard) (Apache-2.0) | The project documents a default-deny YAML policy and audit logging on proxied stdio or HTTP MCP traffic. Direct local tools outside that route are invisible to the proxy. |
| [Open Policy Agent](https://www.openpolicyagent.org/docs/management-decision-logs) | Decision logs can include input and result, with configurable masking. A policy evaluation record alone cannot prove execution. |
| [Cedar](https://docs.cedarpolicy.com/auth/authorization.html) | The authorizer evaluates supplied principal, action, resource and context. Matching forbids override permits. The caller must enforce the result. |

## Remaining evidence gaps

A shell invocation can start multiple processes. A tool event alone cannot establish every descendant read, write or network request. The cited material does not establish a common tamper-resistant log, delivery during exporter outages, or equivalent coverage across CLI, IDE, background agents and remote servers. Installed versions, managed settings, hook failure behavior and actual log retention remain deployment-specific questions.
