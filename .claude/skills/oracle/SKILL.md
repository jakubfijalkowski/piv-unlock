---
name: oracle
description: Runs external tool as an oracle that can answer your questions about the project and do a task for you.
---
# Oracle

Consult an external AI oracle (OpenAI Codex CLI) for a second opinion or to perform an action.

## Procedure

1. Run `codex` non-interactively in full-auto YOLO mode with the user's prompt
2. Capture the output
3. Present the oracle's response to the user
4. Incorporate any useful findings into your own work if appropriate

## Execution

Run the following command via Bash, substituting $ARGUMENTS as the prompt:

```
codex exec --yolo $ARGUMENTS"
```

**Flags explained:**
- `exec` — non-interactive mode, streams to stdout
- `--yolo` — no approval prompts, no sandboxing (full autonomy)

## Guidelines

- Present the oracle's full response to the user
- If the oracle's output is very long, summarize the key points
- If the oracle makes file changes, review them and report what changed
- Do NOT blindly trust the oracle — validate its suggestions against your own understanding
- If the oracle fails or errors out, report the error and offer to help directly instead

## Task

$ARGUMENTS
