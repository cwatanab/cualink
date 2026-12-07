---
description: Guardrails and efficiency defaults for driving remote Windows GUIs via the CuaLink MCP server (cualink-client).
---

# CuaLink Workspace Rules

## Call `cualink-client` Directly via MCP

- Always invoke remote GUI tools directly through `call_mcp_tool(ServerName="cualink-client", ToolName=..., Arguments=...)`, even when `cualink-client` is not explicitly listed under `<mcp_servers>`.
- To inspect a tool's input schema, read `<appDataDir>/mcp/cualink-client/<toolName>.json`. If that file does not exist, run `.\cua-driver.exe describe <toolName>` in this workspace.
- Never read Bearer tokens from `cualink.ini` or `.agents/mcp_config.json` to issue manual HTTP / JSON-RPC requests via `curl.exe`, PowerShell, or `BypassSandbox: true`. Manual HTTP probing is allowed only if the user explicitly requests raw HTTP connectivity debugging or `call_mcp_tool` returns a server-unreachable error.

## Efficiency & Safety Defaults

- **Session hygiene**: Pick one short `session` label (e.g., `"ppt-task"`), pass it on every tool call that accepts it, and call `end_session` when done. Leave target app windows open for user review unless told to close them.
- **UIA-first, screenshot-last**: Start with `get_window_state({ include_screenshot: false })`. Only request screenshots (`include_screenshot: true`) when elements are missing from UIA, a coordinate action needs a fresh frame, or final visual verification is required.
- **Batch aggressively**: Use `run_steps` for short fixed sequences and `run_script` for loops, branching, retries, or structured UIA queries (`tree_format: "elements"`).
- **Background-first delivery**: Always attempt `delivery_mode: "background"` first. Escalate to `"foreground"` only after an explicit driver refusal (e.g., `background_unavailable`, `UIA pixel click unavailable`) or a verified no-op.
- **UIAccess worker**: The target PC runs `cua-driver.exe` together with its sibling `cua-driver-uia.exe` (same folder, same release), which handles UWP/WinUI3 UIA and foreground `SendInput`. If foreground input fails with `not at UIAccess integrity`, tell the user to check that `cua-driver-uia.exe` is deployed rather than retrying.
- **Follow the skill**: For multi-step remote Windows GUI automation, read and follow the `cualink-remote-gui` skill (`.agents/skills/cualink/SKILL.md`).
