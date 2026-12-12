# AegisX

AegisX is a local Windows developer security console that monitors AI coding agents in real time and enforces fail-closed workspace guardrails over Named Pipe IPC, MCP stdio interception, and pre-tool-use hooks.

## Key Features

- **Real-Time Agent Discovery:** Detects running `Agentic IDE`, `Agentic App`, and `Agentic CLI` processes via Windows PEB, command-line, open-handle, and TCP attribution, folding child wrappers and MCP servers into clean agent sessions.
- **Attach Guard & Basic Rules:** Per-workspace master guard toggle plus fast Allow/Block read guardrails (`read_file`, `list_directory`, `search_file`) synchronized cleanly across `.agent-rules/`.
- **Per-Agent & Pre-Execution Controls:** Tool permissions, path jail rules, shell command checks, CLI execution modes (`Allow`, `Ask User`, `Block`) with interactive Windows Toast notifications, and tool interception via `AegisX.McpProxy` and `AegisX.HookBridge`.
- **Tamper-Protected Guardrail Storage:** DPAPI + AES-GCM/HMAC-protected policy snapshots with fail-closed fallback, `FrozenDictionary` hot-path evaluation, and asynchronous SQLite WAL audit logging stored under `%LOCALAPPDATA%\AegisX`.
- **System Tray, Startup & Adaptive UI:** Single-instance WinUI 3 tray icon (`Shell_NotifyIconW`) with a pre-warmed `TrayMenuWindow` featuring an expandable **Block Agents Policy** dropdown, headless `--startup` sign-in protection synced with Task Manager, coordinated full shutdown, responsive zero-dependency `SettingsCard` controls, and solid Light/Dark/System themes.

## Architecture

| Component | Target | Responsibility |
| --- | --- | --- |
| `AegisX` (Root WinUI 3 App) | `net8.0-windows10.0.22621.0` | Desktop security console (Dashboard, Agent Monitor, Projects & Rules, Settings) and Windows Toast approvals |
| `AegisX.Core` | `net8.0` | Shared domain models, `PolicyEngine`, `ToolActionMapper`, and DPAPI/HMAC `SecureGuardrailStore` |
| `AegisX.Proxy` | `net8.0` | Windows Job Object process containment (`JobObjectHost`) |
| `backend/AegisX.Daemon` | `net8.0-windows` | Local security service hosting User-SID ACL Named Pipe IPC (`\\.\pipe\aegisx-mcp`), PEB discovery, policy evaluation, CLI guard, and SQLite telemetry |
| `backend/AegisX.McpProxy` | `net8.0-windows` | Fail-closed MCP stdio proxy intercepting downstream MCP tool calls and inspecting suspicious/rug-pull descriptors |
| `backend/AegisX.HookBridge` | `net8.0-windows` | Lightweight pre-invocation and pre-tool-use hook bridge for AI CLI and IDE agents |
| `backend/AegisX.LaunchShim` | `net8.0-windows` | Flicker-free `S-1-5-12` restricted-token launcher shim enforcing kernel NTFS workspace isolation for AI CLIs |
| `backend/AegisX.Backend.Tests` | `net8.0-windows` | xUnit security, policy, IPC, pre-execution, OS guard, and MCP proxy test suite |

For the complete repository layout across all projects, services, views, and tests, see [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md).

## Prerequisites

- Windows 10/11 (`x64` or `ARM64`)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) with Windows App SDK / WinUI 3 workload

New to `.NET` or hitting setup errors? See the step-by-step [Installation Guide](INSTALL.md) and [Install Troubleshooting & Debugging](INSTALL.md#troubleshooting-and-debugging).

## Quick Start (Build, Test & Run)

1. **Build the backend solution first** (required so `AegisX.Daemon.exe` and `AegisX.HookBridge.exe` are built before the UI launches):
   ```powershell
   dotnet build backend/AegisX.Backend.sln
   ```

2. **Build the WinUI 3 desktop console:**
   ```powershell
   dotnet build AegisX.sln -p:Platform=x64 -c Debug
   ```

3. **Run the app:**
   - **Recommended (auto-starts `AegisX.Daemon` automatically):**
     ```powershell
     .\bin\x64\Debug\net8.0-windows10.0.22621.0\AegisX.exe
     ```
     Or launch `AegisX.sln` in Visual Studio (`x64` / `Debug`) with `F5`, or run via CLI:
     ```powershell
     dotnet run --project AegisX.csproj -p:Platform=x64 -c Debug
     ```
     `DaemonLifecycleService` automatically locates and starts the freshest `AegisX.Daemon.exe` over `\\.\pipe\aegisx-mcp`. Closing the window (`X`) minimizes to the system tray; double-click the tray icon to restore, or right-click and choose **Exit AegisX** to stop both the desktop console and `AegisX.Daemon` cleanly. Use `--startup` to launch headlessly into the system tray.

   - **Optional (run `AegisX.Daemon` with live console logs in a separate terminal):**
     ```powershell
     dotnet run --project backend/AegisX.Daemon -- --console-log
     ```
     Then launch `AegisX.exe`; the desktop console detects and attaches to the running daemon instance.

4. **Run backend security & integration tests (optional):**
   ```powershell
   dotnet test backend/AegisX.Backend.sln
   ```

5. **Configure MCP clients (optional):**
   See [mcp-client.example.json](backend/config/mcp-client.example.json) and [BACKEND_ARCHITECTURE.md](backend/BACKEND_ARCHITECTURE.md) for wrapping downstream MCP servers with `AegisX.McpProxy.exe`.

Runtime state (encrypted guardrail vault, SQLite telemetry database, and logs) is stored per user under `%LOCALAPPDATA%\AegisX`.
