# API keys and logins: rules for every AI agent (Claude, Codex, Antigravity)

1. Never read, print, copy, move, encode, or edit an API key or login file: every path in `core/services.yaml`
   (`~/.config/<service>/`, `~/.env`, `~/.ssh`, `~/.gnupg`, and the agents' own login files). Never put a key, token,
   or password in a command line, a repository, a settings file, a log, or a message.
2. A script that needs a key loads it itself from its hardcoded path and prints only a status ("success" or "failed"),
   never the key, a token, request headers, or raw client exception text (print the exception type only).
3. The human user sets up, tests, and rotates keys in their own terminal. If a step needs a key you cannot access,
   stop and say so. Never work around a block (no renaming, copying, decoding, alternate tools, or asking to bypass a
   sandbox to reach a key).
4. External service output may reach an AI provider only if its `services.yaml` entry lists that provider (`anthropic`,
   `openai`, `google`) under `content_may_reach`. Unlisted or unreviewed means no.
5. Never create a key or log in to a service yourself.
6. If a key, token, or password ever appears in output, a file, or a log: stop immediately, do not repeat it, and tell
   the user which file or command showed it so they can rotate it.
