# What makes developers keep or bypass agent checks?

[Find evidence of unmet developer needs](https://github.com/ClemensSchartmueller/jev-guard/issues/218)

## First-hand reports

- **Reasons to keep checks.** A [Claude Code user](https://github.com/anthropics/claude-code/issues/39233) reported that maintaining local allow rules was tedious. Skipping permissions removed interruptions but had led to destructive or overly aggressive changes requiring supervision. They wanted automatic screening. This is a report of using bypass and wanting protection, with no follow-up on retention.
- **Reasons to switch checks off.** A [Claude web user](https://github.com/anthropics/claude-code/issues/98159) described repeatedly returning to approve website access during research and requested a persistent skip option. This documents intent on the web surface. It does not establish CLI behavior.
- **Unclear authorization scope.** A [Codex desktop user](https://github.com/openai/codex/issues/17623) could not predict whether a remembered approval would cover small variations of a command. They wanted to see the scope and authorize a class of routine operations. A saved decision can still leave the user unsure when work will stop again.

## First useful result

These are documented steps from an existing agent installation. The comparison uses the earliest visible feedback as a proxy for time. No installations were timed. A standalone verdict does not demonstrate that a live hook ran.

| Tool | Discovery and setup | Configuration and first feedback |
| --- | --- | --- |
| [Claude Code permissions](https://code.claude.com/docs/en/permissions) | Built in. A permission prompt exposes the feature during use. | Open `/permissions` to inspect rules and their sources. Allow, ask and deny rules control future requests. No separate install to reach the first prompt. |
| [Destructive Command Guard](https://github.com/Dicklesworthstone/destructive_command_guard/blob/main/README.md) | The README installer downloads the platform binary and configures supported hooks. | After installation, `dcg explain "command"` shows why a command matches. Discover additional packs with `dcg packs` and select them in configuration. |
| [jev-guard](https://github.com/ClemensSchartmueller/jev-guard/blob/fcee831fc27e81096a0a872561bebe927d4c8a03/README.md#quick-start) | README examples show verdicts before setup. The Node 18+ npx installer registers project hooks. | After install, `jev-guard eval --cmd "git status"` gives a local verdict. Semantic evaluation adds key acquisition and environment setup. Check with `doctor`. Codex users must also trust hooks via `/hooks` after installation or changes. |

The distinction matters for unattended use. [jev-guard documents](https://github.com/ClemensSchartmueller/jev-guard/blob/fcee831fc27e81096a0a872561bebe927d4c8a03/README.md#why-jev-guard) that unresolved calls without a key lead to ASK. In Claude Code and Codex this blocks the call, while Antigravity prompts. A successful local example alone cannot tell a developer how often work will stop.

## Limits

These three self-selected reports have no denominator. None measures jev-guard adoption, actual discovery channels, abandonment during setup, false positives per session, or continued use after a block. The reports support the existence of these needs. Their frequency, relative importance and transfer to third-party guards remain unknown.
