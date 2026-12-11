# Claude Code adapter

- **Settings:** `~/.claude/settings.json`.
  - `permissions.deny`: `Read(...)`, `Edit(...)` (`/**` for folders), and `Bash(*<path>*)` for every protected path.
  - `hooks`: non-destructively appends `bus.py hook --agent claude --event SessionStart` and `UserPromptSubmit` while preserving existing user hooks.
- **Instructions:** Import `core/RULES.md` via `@<path>/core/RULES.md` in `~/.claude/CLAUDE.md`.
- **Limits:** `Bash(...)` deny rules match command text rather than execution semantics; never rely on them as a substitute for minimal-privilege keys and rotation.
