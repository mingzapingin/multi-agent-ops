# Claude Code adapter

- **Settings:** `~/.claude/settings.json`.
  - `permissions.deny`: `Read(...)`, `Edit(...)` (`/**` for folders), and `Bash(*<path>*)` for every protected path.
  - `hooks`: non-destructively appends `bus.py hook --agent claude --event SessionStart` and `UserPromptSubmit` while preserving existing user hooks.
- **Instructions:** Import `core/RULES.md` via `@<path>/core/RULES.md` in `~/.claude/CLAUDE.md`.
  - Paths outside the home folder are written as `//abs/path`: Claude reads a single leading slash as relative to the settings file.
- **Limits:** `Bash(...)` deny rules match command text rather than execution semantics (a `cd` into the key's folder is enough to miss them); never rely on them as a substitute for minimal-privilege keys and rotation. For an enforced boundary, also turn on Claude Code's sandbox (`sandbox.enabled`) and list your key folders under `sandbox.filesystem.denyRead` in `~/.claude/settings.json`.
