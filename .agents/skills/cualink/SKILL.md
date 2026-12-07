---
name: cualink-remote-gui
description: >-
  Launch, inspect, drive, and automate remote Windows GUI applications through the
  CuaLink MCP server (cualink-client / cua-driver). Use whenever the user asks to
  control or automate Windows apps via CuaLink.
---

# CuaLink Remote GUI Automation Guide

## 1. MCP Access & Tool Selection

`cualink-client` is a lazy MCP server backed by `cua-driver` over CuaLink's reverse tunnel. On the target PC, `cua-driver.exe` delegates UIAccess-gated work (UWP/WinUI3 UIA, `delivery_mode: "foreground"` `SendInput`, `hotkey` foreground swaps) to the sibling `cua-driver-uia.exe` worker placed in the same folder.

- Invoke tools with `call_mcp_tool(ServerName="cualink-client", ToolName="...", Arguments={...})`.
- Look up unknown arguments in `<appDataDir>/mcp/cualink-client/<toolName>.json`; if absent, run `.\cua-driver.exe describe <toolName>`.
- Never scrape tokens from `cualink.ini` or `.agents/mcp_config.json` for manual HTTP calls unless explicitly asked to debug raw HTTP transport or MCP is unreachable.

| Goal | Preferred Tool | Notes |
| :--- | :--- | :--- |
| Find running windows / HWND | `list_windows` | Filter with `app` when checking if an app is already open. |
| Find installed apps / AUMIDs | `list_apps` | Use to confirm Store/MSIX `aumid` or desktop launch path. |
| Start an app in background | `launch_app` | Prefer `aumid` for Windows 11 Store/MSIX apps; `name` or `path` for desktop `.exe`. |
| Inspect UIA tree (cheap) | `get_window_state` | Pass `include_screenshot: false`; narrow large trees with `query` or `since: "latest"`. |
| Short fixed sequence | `run_steps` | Single round-trip for deterministic step lists. |
| Loops / branches / structured UIA | `run_script` | Up to `max_calls: 500`, `timeout_ms: 120000`; keeps intermediate data out of context. |
| Confirm final state | `verify_state` / `get_window_state` | Never assume success from unverified input dispatch. |
| Clean up session state | `end_session` | Always call at task end; keep target windows open unless asked to close. |

## 2. Standard Workflow

### Step 1: Identify or Launch the Target App

- Choose a short `session` label (e.g., `"excel-report"`) and pass it on every call that accepts `session`.
- Call `list_windows({ app: "...", session })` first if the app might already be running.
- Use `launch_app` for new launches. For Windows 11 Store/MSIX apps (Calculator, Notepad, Paint, etc.), legacy `System32` `.exe` stubs exit immediately and lose the real process `pid`—pass `aumid` (e.g., `Microsoft.WindowsCalculator_8wekyb3d8bbwe!App`) or discover it via `list_apps`.

### Step 2: Inspect UIA First (Avoid Unnecessary Screenshots)

- Call `get_window_state({ pid, window_id, include_screenshot: false, session })` to obtain `tree_markdown`, `snapshot_id`, and `id=<AutomationId>` without loading images into context.
- For large windows, narrow with `query` (case-insensitive substring or `a|b`) or `since: "latest"` for diffs.
- **Structured attributes (`frame`, `screenshot_frame`, `enabled`, `value`, `actions`)**: Do not pass `tree_format: "elements"` on a direct `get_window_state` call (the text response may omit `structuredContent.elements`). Instead, call `app.getState({ include_screenshot: false, tree_format: "elements", ... })` inside `run_script` and `return` only the compact fields you need.
- Capture screenshots (`include_screenshot: true`) only when UIA omits controls, coordinate actions need a frame, or visual verification is required.

### Step 3: Execute Efficiently (Background-First)

- Use `run_steps` for short fixed sequences; use `run_script` for loops, conditionals, retries, or high-volume inputs.
- Resolve targets dynamically inside `run_script` from `app.getState(...)` (by `id=<AutomationId>`, `role`, and `label`) rather than hardcoding row indices or pixel coordinates.
- **Batching long loops safely**: `run_script` is capped at `max_calls: 500` and `timeout_ms: 120000`. For many iterations, guard with wall-clock time (e.g., `if (Date.now() - startMs > 100000) break;`), return completed counts, and split across batches.
- **Background-first escalation**: Keep `delivery_mode: "background"` (default) on the first attempt. Switch to `"foreground"` only if the driver explicitly rejects background delivery (e.g., `background_unavailable`, `UIA pixel click unavailable`) or returns a verified no-op.
- **UIAccess worker**: Foreground escalation relies on `cua-driver-uia.exe`. If `"foreground"` still fails with `not at UIAccess integrity` / `foreground_unavailable`, report to the user that `cua-driver-uia.exe` must sit next to `cua-driver.exe` on the target PC (same release) instead of retrying indefinitely.

### Step 4: Verify & End Session

- Verify the outcome with `verify_state` or a final `get_window_state({ include_screenshot: false })`.
- For visual deliverables (drawing, layout, formatting, deleting canvas objects), take one final screenshot (`get_window_state({ include_screenshot: true, include_accessibility_tree: false, max_image_dimension: 1280 })`) to catch stray overlays, accidental paste artifacts, or zoom clipping.
- Call `end_session({ session })` before finishing. Leave the application window open so the user can inspect the result unless explicitly instructed to close it.

## 3. Platform & App-Type Pitfalls

### Coordinate Actions (`click(x, y)` / `drag`)
- Any `get_window_state({ include_screenshot: false })` call clears the active screenshot frame; subsequent pixel `click` / `drag` calls fail with `No screenshot frame`.
- Refresh the frame right before coordinate input inside `run_script`:
  `await app.getState({ include_screenshot: true, include_accessibility_tree: false, max_image_dimension: 1280 });`
- Use `screenshot_frame` (window-local screenshot pixels) for window-scoped pointer actions, not `frame` (screen-absolute desktop pixels).

### Win32 / Microsoft Office (Ribbon & Side Panels)
- **SplitButton dropdowns**: Invoking a `SplitButton` (e.g., Shape Fill) applies its current value. To open the palette/menu, click its child `MenuItem` (`actions: [expand]`).
- **Numeric `Spinner` + `Edit` inputs**: Direct `setValue` on a `Spinner`, or `setValue` on its `Edit` followed by background `pressKey("return")` (`PostMessage`), may update text without committing to the document. Reliable 100% background commit: call `setValue` with `(target - step)` on the `Edit`, then UIA `click` (`Invoke`) the immediately following increment button (`element_index + 1`), and verify `Spinner.value` changed.
- **Selection-pane `TreeItem`s**: UIA `click` on a `TreeItem` can trigger visibility `Toggle` rather than selection—always inspect `actions` before clicking.
- **Ribbon gallery loops (PowerPoint Shapes/Styles)**: Gallery items (e.g., `"楕円"`) often appear multiple times across tabs or scrolled rows, and stale tokens fall back to `PostMessage` no-ops. Re-query `getState({ include_screenshot: true, tree_format: "elements" })` per iteration, filter by visible `screenshot_frame` region (e.g., active tab `x` and smallest `y`), and click the `screenshot_frame` center with `delivery_mode: "foreground"`.
- **Foreground drag/click retries & shape styling**: Wrap `foreground` `drag`/`click` in a short retry loop (3–4 attempts) to absorb transient `foreground_unavailable` activation races. After drawing a shape, click its center to ensure selection, then click a visible `"塗りつぶし - ..."` / `"枠線 - ..."` style `ListItem` on the Shape Format tab (or expand `"クイック スタイル"`) via its `screenshot_frame` center.

### UWP / WinUI3 / XAML Apps
- Background `type_text` (`WM_CHAR`) often fails to reach CoreInput. Prefer UIA `element_token` actions (`click` / `InvokePattern` / `ValuePattern`).

### `run_script` Arguments & Limits
- `run_script` accepts only `script`, `max_calls` (default `100`, max `500`), and `timeout_ms` (max `120000`). Do NOT pass `pid`, `window_id`, or `session` at top level.
- Estimate total driver calls before looping (e.g., 100× `typeText` + `pressKey` = 200+ calls) and set `max_calls` explicitly.

### Multi-Process Browsers & Window Transitions
- Browsers like Microsoft Edge (`msedge.exe`) may host the actual window under a different `pid` than `launch_app` returned. If `list_windows({ pid })` returns 0 windows, query `list_windows({ app: "msedge" })`.
- Opening a new document (e.g., Excel "Blank workbook" from Backstage) can replace the `window_id`. If `No window with window_id ... exists` occurs, re-run `list_windows({ pid })`.
- `Chrome_WidgetWin_1` windows reject background keystrokes (`press_key`); escalate to `delivery_mode: "foreground"`.

## 4. Minimal `run_script` Pattern

```js
const app = await cua.getApp({ pid, windowId });
const startMs = Date.now();
const done = [];

for (const item of items) {
  if (Date.now() - startMs > 100000) break;
  const st = await app.getState({ include_screenshot: false, tree_format: "elements", max_elements: 450 });
  const target = st.elements.find(e => e.role === "Button" && e.label === item.label);
  if (!target) throw new Error(`Missing control: ${item.label}`);
  await app.click(target.element_token);
  done.push(item.label);
}

return { completed: done.length, total: items.length, elapsedMs: Date.now() - startMs };
```
