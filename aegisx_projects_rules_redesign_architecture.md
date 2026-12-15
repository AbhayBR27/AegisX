# AegisX — Projects & Rules Redesign Architecture & Changes

This document specifies all frontend, backend, OS-level enforcement, and performance changes required to upgrade **Projects & Rules** across `AegisX.Core`, `backend/AegisX.Daemon`, `backend/AegisX.HookBridge`, `backend/AegisX.McpProxy`, `backend/AegisX.Backend.Tests`, and the WinUI 3 client (`Views/`, `ViewModels/`).

## 1. Summary of Core Changes

1. **Zero "Ask User" Fatigue in Projects & Rules:**
   * Remove `Ask User` from all Project Basic Rules, Per-Agent Command Rules, Path Jail rules, and Shell Regex rules.
   * Every rule inside **Projects & Rules** is strictly binary **`Allow | Block`**.
   * Keep **`Ask User`** exclusively on **Agent Monitor → Block Agents** (prompting at most once per CLI launch).

2. **Clean Project Baseline Inheritance (Zero Duplication):**
   * `read_file`, `list_directory`, and `search_file` are owned at the **Project Folder** level (`Basic Rules`).
   * Inside an individual running agent, those 3 rules are **not** duplicated in the main command table. Instead, a compact **Project Baseline Inheritance** banner displays the inherited values alongside an optional **"Override Project Basic Rules for this Agent"** switch (with a **Reset to Project** button).

3. **Rename "MCP Tool" $\rightarrow$ "Agent Command Rules" (Preset-Only):**
   * Rename the per-agent tab and headers from `Tool Permissions` / `MCP TOOL` to **`Agent Command Rules`**.
   * Remove custom command creation (`Tool name / Scope / Add / Update` and `Remove` buttons) from this tab so it strictly displays the **7 verified, backend-backed preset command rules** grouped cleanly into:
     * **File Mutations:** `write_file`, `delete_file`
     * **Secrets & Data:** `env_read`, `database_query`
     * **Execution & Network:** `execute_command`, `git_commit`, `fetch_url`
   * Dedicated third-party MCP server tool governance will be built separately in a future release.

4. **One-Click "Safe Preset" Button Inside Individual Agents:**
   * Add a **Safe Preset** button in the top header of the Per-Agent view.
   * Clicking **Safe Preset** immediately configures the agent for read-only inspection:
     * Allows `read_file`, `list_directory`, `search_file` (enabling the per-agent Basic Rules override only if the project baseline currently blocks any of the 3).
     * Blocks all 7 mutating, secret, database, shell, git, and network commands (`write_file`, `delete_file`, `env_read`, `database_query`, `execute_command`, `git_commit`, `fetch_url`).
   * Displays an active **Safe Preset Active** / **Safe Mode Active** visual state whenever the agent's effective rules match the preset.

5. **Generalized Enforcement for All 7 Agent Command Rules (100% Free, 100% Local, Humans Unrestricted):**
   * Works identically on **any** registered folder on any drive (zero hardcoded paths).
   * **Humans stay 100% unrestricted** in separate terminals, File Explorer, and editors because all NTFS `Deny` ACEs target only `NT AUTHORITY\RESTRICTED` (`S-1-5-12`).
   * **Master `Attach Guard = OFF`** immediately clears all `S-1-5-12` ACEs (root folder, `.env*`, `.git` subdirs, and local `*.db`/`*.sqlite` files) and disables enforcement while preserving saved rules.

6. **0% Flicker & Sub-10 ms Button Latency:**
   * **WinUI 3 Client:** Optimistic in-place property updates on `DispatcherQueue` (`0 ms` visual lag) with per-workspace/per-agent mutation sequence guards preventing stale broadcast snap-backs, and zero `ObservableCollection` resets or visual-tree rebuilds on toggle clicks.
   * **Backend Daemon:** Fast-path IPC (`< 5 ms`: SQLite + DPAPI/HMAC save + atomic `RuleSnapshotCache` swap + broadcast), coalesced latest-state-wins background NTFS/disk sync, and no-op ACE comparison short-circuits.

## 2. Complete 10-Rule Enforcement Matrix (`IsGuardAttached == true`)

| Rule | Scope | Mode | Plane 1: Kernel NTFS (`S-1-5-12`) | Plane 2: `HookBridge` & `McpProxy` | Plane 3: Quiet Process Subtree (`ProjectFolderGuardWorker`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`read_file`** | Project Basic *(overridable)* | `Allow \| Block` | `Deny ReadData` (`ObjectInherit, InheritOnly`) | Blocks `Read`, `view_file`, `read_file` | Fails closed on un-sandboxed agents |
| **`list_directory`** | Project Basic *(overridable)* | `Allow \| Block` | `Deny ListDirectory` (`ContainerInherit`) + subfolder metadata deny | Blocks `LS`, `Glob`, `list_directory` | Fails closed on un-sandboxed agents |
| **`search_file`** | Project Basic *(overridable)* | `Allow \| Block` | `Deny ReadAttributes \| ReadExtendedAttributes \| ReadPermissions` (`InheritOnly`) | Blocks `Grep`, `search_file`, `codebase_search` | Quietly kills child search commands (`Select-String`, `findstr`, `rg`, `grep`, `Get-Item`, `Test-Path`) |
| **`write_file`** | Agent Command | `Allow \| Block` | `Deny WriteData \| AppendData \| CreateFiles \| CreateDirectories \| WriteAttributes \| WriteExtendedAttributes` | Blocks `Write`, `Edit`, `MultiEdit`, `apply_patch` | Quietly kills un-sandboxed write scripts |
| **`delete_file`** | Agent Command | `Allow \| Block` | `Deny Delete \| DeleteSubdirectoriesAndFiles` | Blocks `Delete`, `delete_file`, `remove_file` | Quietly kills `Remove-Item`, `del`, `rm`, `rmdir` |
| **`env_read`** | Agent Command | `Allow \| Block` | `Deny ReadData \| ReadAttributes \| ReadExtendedAttributes` on `.env`, `.env.*` (excluding `.example`/`.sample`/`.template`), `*.pem`, `*.key`, `secrets.*` | Blocks `env_read` tools and secret file reads | Quietly kills env-dump shells (`Get-ChildItem Env:`, `dir env:`, `set`, `printenv`) |
| **`database_query`** | Agent Command | `Allow \| Block` | `Deny ReadData \| WriteData \| ReadAttributes` on `*.db`, `*.sqlite`, `*.sqlite3`, `*.duckdb`, `*.mdb`, `*.accdb` | Blocks SQL/DB tools (`database_query`, `sqlite_*`, `postgres_*`, `mysql_*`) | Quietly kills DB CLIs (`sqlite3`, `psql`, `mysql`, `sqlcmd`, `mongosh`, `redis-cli`) |
| **`execute_command`** | Agent Command | `Allow \| Block` | *(Process-level)* | Blocks `Bash`, `run_command`, `execute_command` | Quietly kills non-shim child shells (`pwsh`, `powershell`, `cmd`, `bash`, `sh`, `wsl`) |
| **`git_commit`** | Agent Command | `Allow \| Block` | `Deny WriteData \| AppendData \| CreateFiles \| CreateDirectories \| Delete` on `.git\refs`, `.git\logs`, `.git\objects`, `.git\COMMIT_EDITMSG` (keeps `git status`/`diff`/`log` working) | Blocks `git_commit` / mutating git tools | Quietly kills `git commit`, `git push`, `git tag`, `git merge`, `git rebase` |
| **`fetch_url`** | Agent Command | `Allow \| Block` | *(Network/process-level)* | Blocks `fetch_url`, `web_fetch`, `WebFetch`, `WebSearch` | Quietly kills outbound fetch tools (`curl`, `wget`, `iwr`, `irm`, `bitsadmin`, `certutil -urlcache`) without touching the agent's own LLM API connection |

> **Terminal Stability Rule:** All child-process terminations in `ProjectFolderGuardWorker` must be **quiet** (`TerminateProcessTree` / `TryKillProcessTree` + `TelemetryDecision.Blocked` audit log)—never calling `WriteTerminalErrorAndTerminate` (`AttachConsole` / TUI screen-wipe) while the parent agent stays alive.

## 3. Multi-Agent & Precedence Rules

1. **Evaluation Precedence (`HardenedPolicyEvaluator`):**
   * If `IsGuardAttached == false` $\rightarrow$ **`Allow`** immediately (zero enforcement).
   * For `read_file`, `list_directory`, `search_file`: use the agent's override if `OverrideBasicRules == true`, otherwise inherit the Project's `BasicRules`.
   * For the 7 `Agent Command Rules`, `Path Jail`, and `Shell Regex`: evaluate the active agent's binary `Allow | Block` rules.
   * Normalize any legacy persisted `Ask` / `RequireApproval` decisions in Projects & Rules to `Block` (fail-closed) or `Allow` cleanly without breaking existing SQLite/DPAPI stores.

2. **Multi-Agent NTFS Reconciliation (`NtfsAgentGuardService`):**
   * When a single agent is running in a folder (or all active agents agree on `Block`), enforce via Windows NTFS `S-1-5-12` ACEs directly.
   * If two live agents in the same folder disagree on a rule (e.g., Agent A sets `write_file = Block`, Agent B sets `write_file = Allow`), lift that specific NTFS ACE and enforce per-PID via `HookBridge` + `McpProxy` + `ProjectFolderGuardWorker` so neither agent breaks the other.

## 4. Files to Update

| Layer | Files |
| :--- | :--- |
| **Shared Core** | `AegisX.Core/AegisModels.cs`, `AegisX.Core/ToolActionMapper.cs`, `AegisX.Core/PolicyEngine.cs` |
| **Daemon Policy & OS Guard** | `backend/AegisX.Daemon/Services/NtfsAgentGuardService.cs`, `backend/AegisX.Daemon/Services/WorkspacePolicyService.cs`, `backend/AegisX.Daemon/Services/HardenedPolicyEvaluator.cs`, `backend/AegisX.Daemon/Services/WorkspaceClassFolderSyncService.cs`, `backend/AegisX.Daemon/Workers/ProjectFolderGuardWorker.cs`, `backend/AegisX.Daemon/Contracts/IpcWireContracts.cs`, `backend/AegisX.Daemon/Ipc/IpcRequestRouter.cs` |
| **Hook & Proxy** | `backend/AegisX.HookBridge/`, `backend/AegisX.McpProxy/` |
| **WinUI 3 Client** | `ViewModels/MainViewModel.cs`, `Views/ProjectsRulesPage.xaml`, `Views/ProjectsRulesPage.xaml.cs` |
| **Automated Tests** | `backend/AegisX.Backend.Tests/OsLevelFolderGuardTests.cs` (and related policy/IPC tests) |