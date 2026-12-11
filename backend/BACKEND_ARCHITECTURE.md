# AegisX — Backend Architecture & Implementation Guide

> **Scope:** Architectural blueprint and step-by-step implementation guide for building the AegisX backend based on a full analysis of the existing WinUI 3 desktop frontend (`winui3/`) and companion React/Vite workspace (`../`).

---

## 1. Current Project Analysis

### 1.1 Solution & Build Configuration (`winui3/`)
| Component | Observed Configuration |
|---|---|
| **Solution** | `AegisX.sln` (Visual Studio 17, `Debug`/`Release` for `x64` & `ARM64`) |
| **Desktop App** | `AegisX.csproj` — `.NET 8` (`net8.0-windows10.0.22621.0`), `TargetPlatformMinVersion` `10.0.19041.0`, `OutputType=WinExe`, `UseWinUI=true`, `WindowsPackageType=None`, `WindowsAppSDKSelfContained=true`, `Nullable=enable` |
| **Dependencies** | `Microsoft.WindowsAppSDK` (`1.6.241114003`), `Microsoft.Windows.SDK.BuildTools` (`10.0.26100.1742`) |
| **Manifest** | `app.manifest` — `PerMonitorV2` DPI awareness, `AegisX.Desktop` v`1.4.2.0` |
| **UI Architecture** | Pure MVVM (`Models/AegisModels.cs`, `ViewModels/MainViewModel.cs`, `Services/PolicyEngine.cs`, `Services/SeedData.cs`, `Views/*.xaml`) |

### 1.2 Parent Companion Workspace (`../`)
| Component | Observed Configuration |
|---|---|
| **Stack** | React `19.0.1`, Vite `8.3.0`, TypeScript `7.0.2`, Tailwind CSS `4.3.3`, Motion `12.23.24` |
| **Declared Backend-Capable Deps** | `express` (`^4.21.2`), `dotenv` (`^17.2.3`), `@google/genai` (`^2.4.0`), `tsx` (`^4.21.0`) — currently unused by `src/App.tsx` |
| **Purpose** | Interactive web mirror of the WinUI 3 console + source viewer (`src/data/winui3Sources.ts`) |

### 1.3 What the Frontend Currently Simulates (Mocked Boundaries)
Right now, all data and enforcement live in memory inside `ViewModels/MainViewModel.cs` and `Services/SeedData.cs`:

1. **Named Pipe Transport (`\\.\pipe\aegisx-mcp`)**: `PipeConnected` and `PipeEndpoint` in `MainViewModel` are UI-only flags; no `NamedPipeClientStream` / `NamedPipeServerStream` exists yet.
2. **Process & Proxy Lifecycle**: `ActiveProxy` entries (`Pid = 18420`, `9104`) are seeded; a 1-second `DispatcherQueueTimer` increments `UptimeSeconds` locally. `KillAgent()` only removes the item from `ObservableCollection` and `RestartProxies()` re-inserts `SeedData.CreateInitialProxies()`.
3. **MCP Tool Interception**: Only simulated via `AgentMonitorPage` ("Test MCP Call" -> `MainViewModel.SimulateToolCall()` -> `PolicyEngine.EvaluateToolCall()`). No real MCP JSON-RPC traffic is intercepted.
4. **Persistence**: Workspaces, agent policies, `PathJailPatterns`, `ShellRegexPatterns`, `TelemetryCalls`, theme, and DPI settings reset on app restart. KPIs (`148` allowed, `3` blocked) are hardcoded baselines in `MainViewModel.Kpis`.
5. **Policy Engine Gaps to Address in Backend**:
   - `AgentConfig.PathJailPatterns` is editable in `ProjectsRulesPage`, but `PolicyEngine.EvaluateToolCall()` only checks `IsPathInsideWorkspace()` + `.env`/`id_rsa` rather than evaluating custom glob patterns.
   - `MainViewModel.PendingApproval` holds a single request rather than a queue of concurrent prompts across multiple agents.
   - `AgentMonitorPage.xaml` currently displays a static `Workspace: C:\Projects\MyApp` header label.

---

## 2. Recommended Backend Architecture

Because AegisX is a **local Windows 11 developer security console** controlling **local AI agents**, **Windows Named Pipes (`\\.\pipe\aegisx-mcp`)**, and **OS processes**, the cleanest and most native backend stack is **100% .NET 8** alongside the WinUI 3 app—requiring zero extra runtime (no Node/Python required on end-user machines) and allowing you to share models and policy logic directly with the frontend.

```text
+-----------------------+       MCP stdio / HTTP        +-------------------------+
|   AI Client / Host    | <---------------------------> |     AegisX.McpProxy     |
| (Cursor, Claude, IDE) |                               |  (Lightweight CLI Shim) |
+-----------------------+                               +------------+------------+
                                                                     |
                                                        Named Pipe   |  (JSON-RPC / NDJSON)
                                                   \\.\pipe\aegisx-mcp
                                                                     v
+-----------------------+    Named Pipe (Control/Events) +-------------------------+
|    AegisX (WinUI 3)   | <===========================> |      AegisX.Daemon      |
|  Security Console UI  |                               |  (.NET 8 Worker Host)   |
+-----------------------+                               +------------+------------+
                                                                     |
                          +--------------------+---------------------+--------------------+
                          |                    |                                          |
                          v                    v                                          v
                  +---------------+   +------------------+                       +-----------------+
                  |  AegisX.Core  |   |  SQLite (WAL)    |                       | Target MCP / OS |
                  | Policy Engine |   | Config & Audit   |                       | Child Processes |
                  +---------------+   +------------------+                       +-----------------+
```

### Component Breakdown

#### 1. `AegisX.Core` (Shared .NET 8 Class Library)
Extract domain models, IPC contracts, and security evaluation out of the UI project so both `AegisX` (WinUI 3) and `AegisX.Daemon` use identical types and rules:
- **Contracts**: Shared DTOs for `WorkspaceDto`, `AgentConfigDto`, `ToolPermissionDto`, `TelemetryCallDto`, `PendingApprovalDto`, and Named Pipe envelopes.
- **Hardened `PolicyEngine`**: Authoritative server-side evaluation (the UI should only use it for local preview testers like `PathTestBox` and `RegexTestBox`, never as the security boundary).

#### 2. `AegisX.Daemon` (.NET 8 Worker Service / Windows Service / Tray Host)
The always-on local security daemon that owns state, process supervision, and policy enforcement:
- **Named Pipe Server (`\\.\pipe\aegisx-mcp`)**: Hosts two logical channels (or multiplexed message types on one pipe):
  - **Proxy Channel**: Receives tool call interception requests from `AegisX.McpProxy` instances and blocks/holds the RPC until policy resolves or the user responds to `ApprovalDialog`.
  - **Console Control Channel**: Streams real-time `TelemetryCall` events, `ActiveProxy` heartbeats, and `PendingApprovalRequest` prompts to the WinUI 3 app, and receives commands (`ResolveApproval`, `KillProxy`, `RestartProxy`, `UpdatePolicy`, `RegisterWorkspace`).
- **Process Supervisor**: Launches and monitors wrapped MCP server/agent processes (`System.Diagnostics.Process`), assigns them to a **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), tracks real `Pid` and `StartTime`, and implements `Kill(entireProcessTree: true)`.
- **SQLite Persistence**: Stores workspaces, agent policies, rules, settings, and append-only telemetry logs.

#### 3. `AegisX.McpProxy` (.NET 8 NativeAOT or Console Shim)
A small CLI executable configured in the developer's AI tool (`claude_desktop_config.json`, `.cursor/mcp.json`, VS Code `mcp.json`):
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "C:\\Program Files\\AegisX\\AegisX.McpProxy.exe",
      "args": [
        "--agent", "coder-myapp",
        "--target", "npx",
        "--", "-y", "@modelcontextprotocol/server-filesystem", "C:\\Projects\\MyApp"
      ]
    }
  }
}
```
**How interception works:**
1. AI host spawns `AegisX.McpProxy` over `stdin`/`stdout` (MCP stdio transport).
2. `AegisX.McpProxy` spawns the real downstream MCP server (or tool runner) and connects to `AegisX.Daemon` via `\\.\pipe\aegisx-mcp`.
3. On every MCP `tools/call` JSON-RPC message:
   - Proxy pauses forwarding and sends an `EvaluateToolCall` request to `AegisX.Daemon`.
   - **`Allow` / `Approved`**: Proxy forwards the JSON-RPC call to the downstream MCP server and logs completion.
   - **`Block` / `Deny`**: Proxy immediately returns a standard JSON-RPC error (`-32001: Blocked by AegisX security policy`) to the AI client without touching disk or shell.
   - **`Ask`**: `AegisX.Daemon` pushes a `PendingApprovalRequest` to WinUI 3 (`ApprovalDialog`), suspends the proxy call (`TaskCompletionSource` with configurable timeout, e.g., 60s), and resumes/denies once the developer clicks **Allow Once**, **Allow for Session**, or **Deny**.

#### 4. Optional: Express + Gemini Bridge (Parent `../` Web App)
Since `../package.json` already includes `express` (`4.21.2`) and `@google/genai` (`2.4.0`):
- You can add a lightweight **localhost-only HTTP/WebSocket bridge** (bound strictly to `127.0.0.1` with a per-session bearer token) if you want the React web console to control `AegisX.Daemon` too.
- `@google/genai` can optionally power an **AI Risk Advisor** endpoint (e.g., summarizing why a complex `execute_command` payload is dangerous inside `ApprovalDialog` or explaining regex matches), keeping `GEMINI_API_KEY` strictly server-side as noted in `metadata.json`.

---

## 3. Named Pipe IPC Protocol Design (`\\.\pipe\aegisx-mcp`)

Use **newline-delimited JSON (NDJSON)** or **4-byte length-prefixed UTF-8 JSON** over `NamedPipeServerStream` (`PipeTransmissionMode.Byte`, `PipeOptions.Asynchronous`) using `System.Text.Json`.

### 3.1 Pipe Security (Critical)
Always apply `NamedPipeServerStreamAcl.Create(...)` with a `PipeSecurity` ACL granting `FullControl` **only** to `WindowsIdentity.GetCurrent().User` (and `LocalSystem` if running as a Windows Service) so other local accounts or sandboxed processes cannot inject fake approvals or read telemetry.

### 3.2 Core Message Contracts

| Direction | Message `type` | Payload Summary |
|---|---|---|
| Proxy -> Daemon | `proxy.register` | `{ agentId, workspacePath, pid, commandLine }` |
| Proxy -> Daemon | `proxy.heartbeat` | `{ proxyId, pid }` |
| Proxy -> Daemon | `tool.evaluate` | `{ callId, agentId, tool, argumentsJson }` |
| Daemon -> Proxy | `tool.decision` | `{ callId, decision: "Allow"\|"Block", reason }` |
| Console -> Daemon | `console.subscribe` | `{ clientVersion }` |
| Daemon -> Console | `state.snapshot` | `{ workspaces, activeProxies, telemetry, pendingApprovals, kpis24h }` |
| Daemon -> Console | `telemetry.appended` | `TelemetryCallDto` |
| Daemon -> Console | `approval.requested` | `PendingApprovalDto` |
| Console -> Daemon | `approval.resolve` | `{ requestId, outcome: "once"\|"session"\|"deny" }` |
| Console -> Daemon | `proxy.kill` | `{ proxyId }` |
| Console -> Daemon | `proxy.restart_all` | `{}` |
| Console -> Daemon | `workspace.register` | `{ name, path, initialAgentName }` |
| Console -> Daemon | `workspace.toggle_guard` | `{ workspaceId, enabled }` |
| Console -> Daemon | `agent.update_rules` | `{ agentId, guardAttached, permissions, pathJailPatterns, shellRegexPatterns }` |

> **Important UI Update Needed Later:** Convert `MainViewModel.PendingApproval` from a single nullable object into a FIFO queue (`ObservableCollection<PendingApprovalRequest>`) so concurrent `Ask` prompts from `Planner Agent` and `Coder Agent` never overwrite each other.

---

## 4. Database Schema (SQLite with WAL Mode)

Use **`Microsoft.Data.Sqlite`** (fast, lightweight, zero ORM overhead) or **EF Core Sqlite** stored at `%LocalAppData%\AegisX\aegisx.db` with `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;`.

```sql
CREATE TABLE workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    guard_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    short_name TEXT NOT NULL,
    guard_attached INTEGER NOT NULL DEFAULT 1,
    command_template TEXT NULL
);

CREATE TABLE tool_permissions (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    scope TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('Allow', 'Ask', 'Block')),
    PRIMARY KEY (agent_id, tool)
);

CREATE TABLE path_jail_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    UNIQUE (agent_id, pattern)
);

CREATE TABLE shell_regex_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    UNIQUE (agent_id, pattern)
);

CREATE TABLE telemetry_calls (
    id TEXT PRIMARY KEY,
    timestamp_utc TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('Allowed', 'Approved', 'Blocked')),
    is_from_ask_prompt INTEGER NOT NULL DEFAULT 0,
    agent_id TEXT NULL,
    agent_name TEXT NOT NULL,
    project_name TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    triggered_rule TEXT NOT NULL,
    argument_label TEXT NOT NULL
);

CREATE INDEX idx_telemetry_timestamp ON telemetry_calls(timestamp_utc DESC);
CREATE INDEX idx_telemetry_decision ON telemetry_calls(decision, timestamp_utc DESC);

CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

This directly replaces:
- `SeedData.cs` (only used to seed an empty database on first launch)
- Hardcoded `148` / `3` KPIs in `MainViewModel.Kpis` -> replaced by `SELECT COUNT(*) FROM telemetry_calls WHERE timestamp_utc >= datetime('now', '-24 hours') GROUP BY decision;`
- Ephemeral `SettingsPage` state (`AppTheme`, `SelectedDisplayProfile`, `DpiScalePercent`, `PipeEndpoint`).

---

## 5. Security Hardening for the Real Policy Engine

The current `Services/PolicyEngine.cs` works well for UI simulation, but a real security boundary requires hardening against bypasses:

1. **Canonical Path Resolution + Symlink/Junction Protection**
   - Resolve relative paths against `agent.WorkspacePath` using `Path.GetFullPath(...)`, not string prefix checks alone.
   - Check `FileSystemInfo.LinkTarget` / `ResolveLinkTarget(returnFinalTarget: true)` on existing parent directories and target files so NTFS junctions or symlinks inside the workspace cannot escape to `C:\Users\dev\.ssh\id_rsa`.
   - Strip/reject NT device prefixes (`\\?\`, `\\.\`) and NTFS Alternate Data Streams (`:` after drive letter).
2. **Enforce `PathJailPatterns`**
   - Evaluate `agent.PathJailPatterns` using `Microsoft.Extensions.FileSystemGlobbing` (or custom glob matcher) in addition to workspace root containment.
3. **ReDoS Protection on `ShellRegexPatterns`**
   - Compile user-supplied regexes with `RegexOptions.IgnoreCase | RegexOptions.NonBacktracking` and a strict `TimeSpan.FromMilliseconds(100)` match timeout.
4. **Expanded Secret & Credential Guard**
   - Block `.env*`, `*.pem`, `*.key`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.pypirc`, `.aws/credentials`, `.git/config`, and DPAPI/browser credential stores.
5. **Shell Command Obfuscation Awareness**
   - Flag or normalize PowerShell `-EncodedCommand` / `-enc`, command chaining (`&&`, `;`, `|`), and subshells (`$(...)`, backticks) before running regex checks.
6. **Fail-Closed Policy**
   - If `AegisX.Daemon` is unreachable or crashes while `GuardEnabled` is `true`, `AegisX.McpProxy` must **fail closed** (block or reject tool calls) rather than silently allowing execution.

---

## 6. Recommended Solution Structure & NuGet Packages

Keep `AegisX.sln` as the single entry point by adding three projects alongside `winui3/`:

```text
winui3/
├── AegisX.sln
├── AegisX.csproj                 # Existing WinUI 3 Frontend (references AegisX.Core)
├── AegisX.Core/
│   ├── AegisX.Core.csproj        # net8.0 class library (shared models, IPC DTOs, PolicyEngine)
├── AegisX.Daemon/
│   ├── AegisX.Daemon.csproj      # net8.0-windows worker service (Named Pipe, SQLite, Process Supervisor)
├── AegisX.McpProxy/
│   ├── AegisX.McpProxy.csproj    # net8.0 console shim (MCP stdio <-> Named Pipe)
└── AegisX.Tests/
    ├── AegisX.Tests.csproj       # xUnit tests for Path Jail, ReDoS, PolicyEngine, Pipe IPC
```

### Recommended NuGet Packages
- **`Microsoft.Data.Sqlite`** (or `Microsoft.EntityFrameworkCore.Sqlite`) — local audit log & policy storage
- **`Microsoft.Extensions.Hosting`** + **`Microsoft.Extensions.Hosting.WindowsServices`** — daemon lifecycle & graceful shutdown
- **`System.IO.Pipes.AccessControl`** — Windows SID ACL enforcement on `\\.\pipe\aegisx-mcp`
- **`Microsoft.Extensions.FileSystemGlobbing`** — glob matching for `PathJailPatterns`
- **`ModelContextProtocol`** (official C# MCP SDK, or raw `System.Text.Json` JSON-RPC 2.0) — MCP protocol framing
- **`xUnit`** — unit & integration testing for security rules and IPC

---

## 7. Phased Implementation Roadmap

### Phase 1 — Extract `AegisX.Core` & Add Tests
- Move `PolicyEvaluationResult`, enums, DTOs, and `PolicyEngine` logic into `AegisX.Core`.
- Upgrade `IsPathInsideWorkspace` (symlink resolution + `Path.GetFullPath`) and add `RegexOptions.NonBacktracking` + timeout.
- Write `AegisX.Tests` covering path traversal, NTFS junctions, `.env`/SSH guards, and `PathJailPatterns`.

### Phase 2 — Build `AegisX.Daemon` (Persistence + Named Pipe Server)
- Set up SQLite schema and migration/bootstrapper (seeding initial data from `SeedData` only when DB is empty).
- Implement `NamedPipeServerStream` with `PipeSecurity` ACL on `\\.\pipe\aegisx-mcp`.
- Implement real `ProcessSupervisor` (Windows Job Objects, real PID tracking, uptime from `Process.StartTime`, `KillAgent` process-tree termination).

### Phase 3 — Build `AegisX.McpProxy` (Real MCP Interception)
- Implement stdio JSON-RPC 2.0 reader/writer forwarding `initialize`, `tools/list`, and intercepting `tools/call`.
- Handle blocking `Ask` calls via `TaskCompletionSource` awaiting daemon `tool.decision`.
- Verify fail-closed behavior if the daemon pipe is disconnected.

### Phase 4 — Wire WinUI 3 Frontend (`MainViewModel`)
- Add `AegisPipeClient` service in `winui3/Services/` connecting to `ViewModel.PipeEndpoint` with auto-reconnect.
- Replace local mutations in `MainViewModel` (`ToggleWorkspaceGuard`, `TryRegisterFolder`, `KillAgent`, `RestartProxies`, `ResolvePendingApproval`) with async IPC calls to `AegisX.Daemon`.
- Upgrade `PendingApproval` to a queue (`ObservableCollection<PendingApprovalRequest>`), bind `AgentMonitorPage` workspace subtitle dynamically, and compute 24h KPIs from daemon telemetry queries.
- Add daemon auto-launch or Windows Service status indicator in `SettingsPage`.

### Phase 5 — Verification & Security Audit
- Run end-to-end tests with a real local MCP server (e.g., `@modelcontextprotocol/server-filesystem`) routed through `AegisX.McpProxy`.
- Verify ACL isolation on `\\.\pipe\aegisx-mcp` and confirm fail-closed behavior when `AegisX.Daemon` stops.
- Run secret scanning, SAST, and dependency vulnerability checks before finalizing.
