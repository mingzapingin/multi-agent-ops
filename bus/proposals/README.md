# Cross-Agent Proposals (`bus/proposals/`)

Any agent session (Claude, Antigravity, Codex) proposing a rule change or documenting an operational incident writes a
Markdown note here instead of relying on a single CLI's messaging system.

- **Naming:** `YYYY-MM-DD_<agent>_<repo>_<slug>.md`
- **Contents:** Evidence (commands, logs, commits) + proposed rule wording.
- **Lifecycle:** Supervisor reviews with the user, applies the rule update, and removes or archives the proposal.
