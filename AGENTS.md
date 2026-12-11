# AegisX Engineering & Graphify Rules

## Mandatory Graphify Protocol (No External LLM API Keys Required)
This repository ships with a pre-built repo-local Graphify knowledge graph (`@graphify-out/`) plus repo-local Antigravity integration (`@.agents/rules/graphify.md`, `@.agents/skills/graphify/SKILL.md`, and `@.agents/workflows/graphify.md`). Every agent session (across any Google account) MUST follow this workflow:
1. **Orient First:** Always read `@graphify-out/GRAPH_REPORT.md` first before browsing or grepping source files.
2. **Query Before Raw Search:** Always run one of the scoped local graph commands against `@graphify-out/graph.json` before grepping or opening raw files:
   - `graphify query "<question>"`
   - `graphify path "<NodeA>" "<NodeB>"`
   - `graphify explain "<Node>"`
   - Explore interactively via `@graphify-out/graph.html` when needed.
3. **Keep the Graph Current After Edits (Free, AST-Only):** After modifying code files, run `graphify update .` (uses local AST extraction with `.graphifyignore`; requires zero external API keys) so `@graphify-out/` never goes stale.

## Source of Truth
- Knowledge graph & overview: `@graphify-out/GRAPH_REPORT.md` and `@graphify-out/graph.json`
- Primary architecture & IPC transport: `@backend/BACKEND_ARCHITECTURE.md`
- Backend multi-agent handoff & wiring: `@backend/AGENT_HANDOFF.md`
- Database schema: `@backend/config/schema.sql`
- MCP proxy client config: `@backend/config/mcp-client.example.json`
- Shared domain models & security primitives: `@AegisX.Core/` (`AegisModels.cs`, `PolicyEngine.cs`, `SecureGuardrailStore.cs`, `ToolActionMapper.cs`)
- Kernel process containment: `@AegisX.Proxy/` (`JobObjectHost.cs`, `ProxyOptions.cs`)
- Desktop UI contract alignment: `@ViewModels/MainViewModel.cs`, `@Services/AegisPipeClient.cs`, and `@Views/` (`ProjectsRulesPage`, `RegisterFolderDialog`, `ApprovalDialog`, `AgentMonitorPage`, `DashboardPage`, `SettingsPage`)

## AegisX Architectural Invariants Summary
1. **Subsystem Boundaries:**
   - **`AegisX.Core` (`net8.0`):** Shared domain models, IPC wire DTOs/policies, `PolicyEngine`, `ToolActionMapper`, and DPAPI + AES-GCM/HMAC `SecureGuardrailStore`.
   - **`AegisX.Proxy` (`net8.0`):** Windows Job Object containment (`JobObjectHost` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) terminating wrapped child process trees on close.
   - **`backend/AegisX.Daemon` (`net8.0-windows`):** Local security service owning User-SID ACL Named Pipe IPC, `WorkspacePolicyService`, `HardenedPolicyEvaluator`, `RuleSnapshotCache` (`FrozenDictionary` + `Volatile.Read`), `AgentDiscoveryService`, `CliExecutionGuardService`, `WorkspaceClassFolderSyncService`, `ProjectFolderGuardWorker`, and SQLite WAL persistence.
   - **`backend/AegisX.McpProxy` (`net8.0-windows`):** Lightweight MCP stdio CLI shim (`McpStdioInterceptor`, `SusToolAndRugPullInspector`, `DaemonPipeClient`, `DownstreamProcessHost`) enforcing fail-closed tool interception.
   - **`backend/AegisX.Backend.Tests` (`net8.0-windows`):** xUnit security & integration test suite (`extern alias McpProxy`).
   - **WinUI 3 Client (`AegisX.csproj` / `AegisX.sln`):** MVVM console (`Views/`, `ViewModels/`, `Services/`, `Styles/`, `Helpers/`, `Converters/`) communicating with `AegisX.Daemon` over Named Pipe IPC.
2. **Central Package Management:** Manage all backend NuGet versions centrally in `@backend/Directory.Packages.props`; never add `Version="..."` to `.csproj` files.
3. **User-SID ACL Named Pipe IPC:** Restrict `\\.\pipe\aegisx-mcp` via `NamedPipeServerStreamAcl` (`PipeSecurityFactory`) strictly to `WindowsIdentity.GetCurrent().User` (and `LocalSystem` for service mode), explicitly denying network access and using `NdjsonPipeStream` (`< 1 ms` warm round-trips).
4. **Guardrail Hierarchy & Tamper-Protected Folder Sync:**
   - Master **Attach Guard** toggle per workspace controls overall workspace enforcement (`IsGuardAttached`).
   - **Basic Rules** (`read_file`, `list_directory`, `search_file`) sync automatically with live-running per-agent profiles unless explicitly customized per agent (`IsCustomized`).
   - Per-agent rule editing in `ProjectsRulesPage` applies to live running agents discovered in that project.
   - `WorkspaceClassFolderSyncService` synchronizes read-only protected `.agent-rules/` (previously `.class/`) files (`rules.md`, `policy.json`, `<agent-slug>.md`), `.git/info/exclude`, and `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` pointer blocks, monitored by `ProjectFolderGuardWorker`.
5. **Deep PEB Process & Folder Discovery (`AgentDiscoveryService`):** Discovers running AI processes via PEB/command-line/open-handle inspection and classifies them into `Agentic IDE`, `Agentic App`, and `Agentic CLI` with accurate project-folder attribution.
6. **CLI Execution Guard (`CliExecutionGuardService`):** Supports three runtime modes — `Allow`, `Ask User`, and `Block`.

## Non-Negotiable Security, Speed & Portability Rules
1. **Unbypassable Security:**
   - Restrict Named Pipes with `NamedPipeServerStreamAcl` bound to the current Windows user SID (`WindowsIdentity.GetCurrent().User`), explicitly denying network access.
   - Canonicalize all target file/directory paths via `GetFinalPathNameByHandle` (and full path resolution for non-existent targets) to block `..\`, 8.3 short names, symlinks, and NTFS junction escapes.
   - Protect rule snapshots with `AegisX.Core.SecureGuardrailStore` (DPAPI + HMAC tamper check); fall back to **Deny-All** mode if tampering is detected.
   - Fail closed in `AegisX.McpProxy`: if `AegisX.Daemon` is offline, unreachable, or times out, reject all tool calls immediately.
2. **Sub-Millisecond Performance:**
   - Evaluate Allow/Deny rules from an immutable in-memory `FrozenDictionary` snapshot swapped atomically via `Volatile.Read` (zero disk I/O on the hot path).
   - Use persistent warm Named Pipe connections with `NdjsonPipeStream` framing (`< 1 ms` round-trip).
   - Persist audit telemetry asynchronously via a lock-free `Channel<T>` micro-batched writer to SQLite WAL mode.
3. **Any-Windows-PC Portability:**
   - Target `net8.0-windows` with `PublishReadyToRun=true` and `win-x64` / `win-arm64` runtime support.
   - Embed `backend/config/schema.sql` as an `EmbeddedResource` in `AegisX.Daemon`.
   - Store SQLite DB, logs, and DPAPI rule keys under `%LOCALAPPDATA%\AegisX` (never hardcoded user paths or app installation directories) and scope pipe/mutex names by current User SID.
   - Ensure full functionality under standard non-admin Windows accounts and wrap all OS process/TCP inspection calls in defensive `try/catch` blocks.

## Build & Verification Gate
- After every phase or code change, stop any running `AegisX.Daemon` process if binaries are locked, then run:
  1. `dotnet build backend/AegisX.Backend.sln`
  2. `dotnet test backend/AegisX.Backend.sln`
  3. `dotnet build AegisX.sln -p:Platform=x64 -c Debug`
- Confirm all commands pass with 0 errors before marking work complete.

<!-- aegisx:class-guard:start -->
<!-- AegisX Project Guardrails (DETACHED (Unrestricted)) — Do not modify `.agent-rules/` -->
Read `.agent-rules/rules.md` and `.agent-rules/policy.json` for active AegisX guardrail permissions before accessing project files or running commands.
<!-- aegisx:class-guard:end -->
