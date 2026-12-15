# AegisX Full-Application Audit Report (Pass 2 Updated)

**Audit Scope:** `AegisX` (WinUI 3 Client), `AegisX.Core`, `AegisX.Proxy`, `backend/AegisX.Daemon`, `backend/AegisX.McpProxy`, `backend/AegisX.HookBridge`, `backend/AegisX.LaunchShim`, `backend/AegisX.Backend.Tests`, NuGet/CPM hygiene, and repository cleanliness.  
**Pass 2 Status:** All 5 `[HIGH]` findings (`[HIGH-01]`–`[HIGH-05]`) fixed, regression-tested, and verified with `0 Warning(s)` and `217/217` passing tests. Medium and Low items remain queued for Pass 3.

---

## 1. Executive Summary

### Baseline Build, Analyzer, Test & Vulnerability Status
| Check | Command | Result |
| --- | --- | --- |
| Backend Build + .NET Analyzers | `dotnet build backend/AegisX.Backend.sln /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest --disable-build-servers` | **Passed** (`rc=0`, `0 Warning(s)`, `0 Error(s)`) |
| WinUI 3 Build + .NET Analyzers | `dotnet build AegisX.sln -p:Platform=x64 -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest --disable-build-servers` | **Passed** (`rc=0`, `0 Warning(s)`, `0 Error(s)`) |
| Backend Security & Unit Tests | `dotnet test backend/AegisX.Backend.sln --no-build` | **Passed** (`Failed: 0, Passed: 217, Skipped: 0, Total: 217`) |
| Backend NuGet Vulnerabilities | `dotnet list backend/AegisX.Backend.sln package --vulnerable --include-transitive` | **Clean** (0 vulnerable packages across all 7 backend/test projects) |
| WinUI NuGet Vulnerabilities | `dotnet list AegisX.csproj package --vulnerable --include-transitive` | **Clean** (0 vulnerable packages) |
| Central Package Management | `backend/Directory.Packages.props` vs `backend/*/*.csproj` | **Compliant** (`0` per-csproj `Version="..."` overrides; `0` `bundle_e_sqlite3` vs `bundle_e_sqlcipher` conflicts) |

### Findings Summary by Severity
| Severity | Count | Status |
| --- | --- | --- |
| **Critical** | **0** | Pass 2 Queue (None) |
| **High** | **5** | **5 `[FIXED]` in Pass 2** |
| **Medium** | **4** | Pass 3 Queue |
| **Low** | **4** | Pass 3 Queue |
| **Verified Safe / No-Action** | **12** | Reference Baseline |

---

## 2. Pass 2 Queue — Critical & High Findings

### [HIGH-01] `[FIXED]` `AegisX.LaunchShim` Pre-Launch Global CLI Gate Fails Open on Pipe Timeout (`150 ms`) or Crash
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.LaunchShim/RestrictedTokenRunner.cs`, `backend/AegisX.Backend.Tests/OsLevelFolderGuardTests.cs`, `backend/AegisX.Backend.Tests/SecurityHardeningBaselineTests.cs`
- **Tests:** `LaunchShim_ShimAliasInvocation_FailsClosedWhenDaemonUnreachable_AndPassesThroughOnCleanExit` (`SecurityHardeningBaselineTests`), `LaunchShim_CopiedAliasApphost_ExecutesRealTargetWithRestrictedTokenAndExitCode` & `CleanExitPassThrough_WorksOnlyWhenPipeOfflineAndValidMarkerExists_LaunchShimHookBridgeMcpProxy` (`OsLevelFolderGuardTests`)
- **Resolution Summary:** Fixed pipe-name extraction (`PipeEndpointHelper.ExtractPipeName`), increased `ConnectAsync` timeout from `150 ms` to `1000 ms`, enforced `allow == true` JSON validation, and failed closed (`exit 1` with `[AegisX Guardrail]` error) for shim aliases (`!isExplicitExec`) on unreachable pipe / empty or malformed JSON / IPC exceptions whenever clean-exit is inactive, while preserving clean-exit pass-through and explicit `--exec` direct-sandbox behavior.

---

### [HIGH-02] `[FIXED]` `AegisX.HookBridge` Offline Fallback Fails Open on Unmapped Paths & Relies on Unverified `policy.json`
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.HookBridge/HookDaemonClient.cs`, `backend/AegisX.Backend.Tests/SecurityHardeningBaselineTests.cs`
- **Tests:** `HookDaemonClient_OfflineWithoutCleanExit_FailsClosedOnMarkersAndMutatingSensitiveTools` (`SecurityHardeningBaselineTests`), plus existing offline tests in `PreExecutionEnforcementTests` and `OsLevelFolderGuardTests`
- **Resolution Summary:** Replaced unsigned `policy.json` trust in `EvaluateOfflineFailClosed` with directory marker fail-closed enforcement (any `.agent-rules`/`.class` ancestor directory blocks all tools when `!cleanExit`), added fail-closed blocking on all 7 mutating/sensitive canonical tools (`write_file`, `delete_file`, `execute_command`, `git_commit`, `fetch_url`, `env_read`, `database_query`) even outside marker trees when daemon is offline without clean-exit, and kept `DaemonCleanExitState.IsCleanExitPassThroughActive` pass-through intact.

---

### [HIGH-03] `[FIXED]` Unbounded UI Regex Execution Without Timeout (ReDoS Risk in WinUI Shell Regex Tester)
- **Status:** `[FIXED]`
- **Modified Files:** `Views/ProjectsRulesPage.xaml.cs`
- **Verification:** `dotnet build AegisX.sln -p:Platform=x64 -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest` (`0 Warning(s)`, `0 Error(s)`)
- **Resolution Summary:** Updated `EvaluateRegexTest()` to evaluate via `IsRegexMatchSafe` (`RegexOptions.IgnoreCase | RegexOptions.NonBacktracking` with fallback + explicit `150 ms` `TimeSpan` timeout) and catch `RegexMatchTimeoutException` and `ArgumentException` (`RegexParseException`) cleanly, rendering `REGEX TIMEOUT` / `INVALID REGEX` status badges without blocking the UI thread.

---

### [HIGH-04] `[FIXED]` Recycled-PID Shell Spoofing, Monotonic Key Growth & Write-Only `_blockedPids` in `CliExecutionGuardService`
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.Daemon/Services/CliExecutionGuardService.cs`, `backend/AegisX.Backend.Tests/SecurityHardeningBaselineTests.cs`
- **Tests:** `CliExecutionGuardService_PidReuseCannotSpoofKnownShell_AndExitedKeysPruneWhilePreservingLive` (`SecurityHardeningBaselineTests`), plus all existing `CliExecutionGuardService_*` tests in `Phase3ControlPlaneTests`
- **Resolution Summary:** Replaced bare `HashSet<int> _knownShellPids` with `(int Pid, long CreateTimeTicks)` instance validation (`_knownShellInstances` / `IsKnownLiveShellLocked`), removed the dead write-only `_blockedPids` dictionary, and extended `PruneTransientCooldowns` (`PruneExitedProcessKeysLocked`) to prune exited `(Pid, CreateTimeTicks)` entries from `_allowedKeys`, `_blockedKeys`, `_cliRootKeys`, and `_knownShellInstances` while preserving live active sessions.

---

### [HIGH-05] `[FIXED]` Unbounded Notification ID Sets & Uncleaned `ToastNotification` Event Handlers in `WindowsNotificationService`
- **Status:** `[FIXED]`
- **Modified Files:** `Services/WindowsNotificationService.cs`
- **Verification:** `dotnet build AegisX.sln -p:Platform=x64 -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest` (`0 Warning(s)`, `0 Error(s)`)
- **Resolution Summary:** Replaced unbounded `_shownRequestIds` and `_decidedRequestIds` dictionaries with a thread-safe `BoundedRequestSet` (`MaxTrackedRequestIds = 500` rolling FIFO eviction), cleared both sets inside `ShutdownAndClearAll()`, and detached `Activated`, `Dismissed`, and `Failed` event handlers from `ToastNotification` instances via `DetachToastHandlers` in terminal callbacks and shutdown.

---

## 3. Pass 3 Queue — Medium & Low Findings

### [MEDIUM-01] Local Activation Pipe Missing Explicit `Deny NetworkSid` & Unbounded Line Read
- **Location:** `App.xaml.cs:156-175`
- **Concrete Evidence:** `RunActivationPipeLoopAsync` configures `PipeSecurity` with `PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow)` (`L156-161`) without explicitly adding a `Deny` rule for `WellKnownSidType.NetworkSid` (unlike `PipeSecurityFactory.BuildCurrentUserPipeSecurity` in `backend/AegisX.Daemon/Infrastructure/PipeSecurityFactory.cs:71-75`), and calls `StreamReader.ReadLineAsync(ct)` (`L175`) without a maximum frame byte cap.
- **Risk of Changing:** Low.
- **Recommended Fix:** Add `new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny)` to `RunActivationPipeLoopAsync` and enforce a line size cap (e.g., `64 KiB` or `NdjsonPipeStream`).

### [MEDIUM-02] Accidental Empty `.cs`-Named Directories & Empty Placeholder Folders in Repo Tree
- **Location:**
  - Empty directories (`mode 0o40777`, size `0`) whose names mimic `.cs` files:
    - `backend/AegisX.McpProxy/IDownstreamTransport.cs` (real file lives at `backend/AegisX.McpProxy/Process/IDownstreamTransport.cs`)
    - `backend/AegisX.McpProxy/Transport/SynchronizedLineWriter.cs backend/AegisX.McpProxy/SynchronizedLineWriter.cs` (real file lives at `backend/AegisX.McpProxy/Transport/SynchronizedLineWriter.cs`)
    - `backend/AegisX.Daemon/Configuration/AegisOptions.cs backend/AegisX.Daemon/AegisOptions.cs` (real file lives at `backend/AegisX.Daemon/Configuration/AegisOptions.cs`)
  - Empty unused root directories (0 source files): `.claude`, `.codex`, `.cursor`, `.gemini`, `.windsurf`, `Models`.
- **Concrete Evidence:** Inspected via Python `lstat()`, `icacls`, and `attrib`; the three `.cs`-named entries are empty directories causing file-level read tools expecting `.cs` files to fail with `PermissionError` (`EISDIR`/`EACCES` on Windows).
- **Risk of Changing:** Low (none of these empty directories are referenced by `.csproj` compilation).
- **Recommended Fix:** Remove the three `.cs`-named directories and unused empty root folders (after confirming `git status` tracking state).

### [MEDIUM-03] Hot-Path Dynamic Glob Regex Construction & Uncached Regex Without Timeout in `AegisX.Core`
- **Location:** `AegisX.Core/PolicyEngine.cs:177-206`, `AegisX.Core/ToolActionMapper.cs:992`, `AegisX.Core/ToolActionMapper.cs:1003`
- **Concrete Evidence:**
  - `PolicyEngine.GlobMatches` (`L177-206`) builds a `StringBuilder` and runs `Regex.Escape(c.ToString())` + uncached `Regex.IsMatch(..., RegexOptions.IgnoreCase, RegexTimeout)` on every glob call.
  - `ToolActionMapper.TryExtractNestedShellPayload` calls `Regex.Match(remainder, ..., RegexOptions.IgnoreCase)` at `L992` and `L1003` without `[GeneratedRegex]`/`RegexOptions.Compiled` and without a match timeout.
- **Risk of Changing:** Low.
- **Recommended Fix:** Cache compiled/non-backtracking glob `Regex` objects in `PolicyEngine` with a bounded cache, and replace both `Regex.Match` calls in `ToolActionMapper` with `[GeneratedRegex]` helpers specifying explicit timeouts.

### [MEDIUM-04] Unbounded `_dnsCache` & Per-Tick SQLite Queries on `35 ms–150 ms` Agent Discovery Loop
- **Location:** `backend/AegisX.Daemon/Workers/AgentDiscoveryWorker.cs:12-13`, `L88-97`; `backend/AegisX.Daemon/Services/AgentDiscoveryService.cs:483`, `L551`, `L557-566`, `L4611`, `L4622`
- **Concrete Evidence:**
  - `AgentDiscoveryWorker` executes `RunDiscoveryPassAsync` every `150 ms` (`Allow`) or `35 ms` (`AskUser`/`Block`).
  - Each tick, `AgentDiscoveryService.ScanAsync` executes `await _proxyRepository.ListAsync(ct)` (`L551`, issuing a SQLite read every `35-150 ms` instead of reading an in-memory cache invalidated by `ProxyLifecycleService`), allocates fresh `List<TcpConnectionSample>` and `List<ProcessSample>` (`L557-566`), and inserts into `_dnsCache` (`L4611`, `L4622`) without evicting expired entries.
- **Risk of Changing:** Low–Medium (cached active proxy list must stay consistent on `RegisterProxyAsync` / `HeartbeatAsync` / `UnregisterProxyAsync`).
- **Recommended Fix:** Maintain an in-memory active-proxy cache invalidated on proxy mutations, and prune expired entries (or cap count) in `_dnsCache`.

### [LOW-01] Per-Call Managed Byte/Char Array Allocations in Native Process Inspection Helpers
- **Location:** `backend/AegisX.Daemon/Native/NtProcessReader.cs:243`, `L446`, `L553`, `L566`, `L579`, `L592`, `L603`, `L616`, `L696`; `backend/AegisX.Daemon/Native/OpenDirectoryHandleReader.cs`; `backend/AegisX.Daemon/Native/ModuleInspector.cs`
- **Concrete Evidence:** `TryReadPointer64`/`32` (`new byte[8]`/`[4]`), `TryReadRemoteUnicodeString64`/`32` (`new byte[structSize]`/`new byte[length]`), `ReadRemoteSafeEnvVars` (`new byte[4096]`), and `QueryFullProcessImageNameW` callers (`new char[1024]`) allocate on the GC heap per inspected PID during `35-150 ms` sweeps.
- **Risk of Changing:** Low.
- **Recommended Fix:** Use `stackalloc` (`Span<byte>`) for fixed 4–32 byte reads and `ArrayPool<T>.Shared` for variable/1024+ element native buffers.

### [LOW-02] `KernelProcessGraphService.EvictPid` Omits `_initialShellCwd` Removal
- **Location:** `backend/AegisX.Daemon/Services/KernelProcessGraphService.cs:360`, `L385-399`
- **Concrete Evidence:** `PruneAndRecordTombstones` cleans `_initialShellCwd.TryRemove(cachedPid, out _)` (`L360`), whereas `EvictPid(int pid)` (`L385-399`) removes from `_processCache` (`L387`) and records a tombstone without removing `pid` from `_initialShellCwd`.
- **Risk of Changing:** Very low.
- **Recommended Fix:** Add `_initialShellCwd.TryRemove(pid, out _);` to `EvictPid`.

### [LOW-03] Undisposed Debounce `CancellationTokenSource` in `MainViewModel.QueueTelemetrySearchRefresh`
- **Location:** `ViewModels/MainViewModel.cs:3831-3833`
- **Concrete Evidence:** `_telemetrySearchCts?.Cancel(); var cts = new CancellationTokenSource(); _telemetrySearchCts = cts;` cancels the previous `CancellationTokenSource` on every search/filter change without calling `.Dispose()` on the replaced instance (or disposing `_telemetrySearchCts` inside `Shutdown()`).
- **Risk of Changing:** Low (dispose only after capturing `cts.Token` or once the debounced task finishes in `finally`).
- **Recommended Fix:** Dispose the replaced `CancellationTokenSource` cleanly once its debounced task completes and dispose `_telemetrySearchCts` in `MainViewModel.Shutdown()`.

### [LOW-04] Unused IPC Constant & Dead Private Helper Method
- **Location:** `backend/AegisX.Daemon/Contracts/IpcWireContracts.cs:98` (`DetectedAgentsUpdated = "agents.detected.updated"`), `backend/AegisX.Daemon/Services/WorkspacePolicyService.cs:1829-1857` (`ResolvePreferredAgentName`)
- **Concrete Evidence:**
  - `IpcMessageTypes.DetectedAgentsUpdated` (`IpcWireContracts.cs:98`) has `0` references anywhere in the repository (`AgentDiscoveryWorker` emits `AgentStarted`/`AgentUpdated`/`AgentExited` incremental deltas instead). Also note `IpcMessageTypes.TelemetryAppended` (`L93`) is only consumed by `Services/AegisPipeClient.cs` while the daemon broadcasts `VerdictRecorded` (`L94`).
  - `WorkspacePolicyService.ResolvePreferredAgentName(...)` (`L1829-1857`) is a `private` helper with `0` callers.
- **Risk of Changing:** Very low for removing `ResolvePreferredAgentName` and `DetectedAgentsUpdated`; check backwards-compatibility before removing `TelemetryAppended` or dormant `IpcRequestRouter` routes (`WorkspaceAutoGuard` / `WorkspaceMcpConfig`).
- **Recommended Fix:** Delete `WorkspacePolicyService.ResolvePreferredAgentName` and unused `DetectedAgentsUpdated`.

---

## 4. Verified Safe / No-Action Items

1. **Named Pipe Security (`PipeSecurityFactory.cs:29-97`):** Uses `NamedPipeServerStreamAcl.Create` with explicit `Deny NetworkSid`, `Allow WindowsIdentity.GetCurrent().User`, and `Allow LocalSystemSid`, plus per-connection caller PID/executable/token verification in `NamedPipeCallerVerifier.cs:147-380` cached by `(Pid, CreateTimeTicks)`.
2. **NDJSON Pipe Framing & Bounds (`NdjsonPipeStream.cs:12, 48-51, 142-148`):** Bounds both outbound serialized envelopes and inbound line reads to `DefaultMaxLineBytes` (`4 MiB`), preventing unbounded memory allocation from malformed frames.
3. **Rule Snapshot Cache & HMAC Tamper Lockdown (`RuleSnapshotCache.cs:41-68`, `SecureGuardrailStore.cs:408-611`, `WorkspaceGuardrailStore.cs:140-255`):** Hot-path policy evaluation reads an immutable `FrozenDictionary` snapshot via `Volatile.Read` with zero SQLite disk I/O; corrupted/malformed vault JSON/hex inside `VerifyAndLoadLocked` is caught cleanly (`L605-610`) and trips `IsTamperedDenyAll`.
4. **Symlink, Junction, 8.3 & ADS Canonicalization (`HardenedPolicyEvaluator.cs:862-950+`):** Checks ADS colons and resolves multi-hop reparse points (`DirectoryInfo`/`FileInfo.LinkTarget`, including dangling junctions up to 32 hops) before path matching.
5. **Local State Protection (`LocalStateSecurityService.cs:15-207`, `DaemonCleanExitState.cs:16-238`):** Applies `S-1-5-12` `Deny Read | Write | Delete` only to sensitive DB/vault/key files (`aegisx.db*`, `db.key.dpapi`, `.aegisx`, `.dpapi`) while preserving `daemon.clean-exit`, `bin/`, `shims/`, `logs/`, and `NtfsAgentGuardService.ProtectStateDirectory` blocks restricted-token writes to `%LOCALAPPDATA%\AegisX` while guarding against self-lockout when running restricted.
6. **Clean Process/Job Object Containment (`AegisX.Proxy/JobObjectHost.cs`, `DaemonLifecycleService.cs:234-270`):** Daemon and MCP downstream child trees run under `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and `WaitAndCloseProcessHandles` (`RestrictedTokenRunner.cs:858-882`) closes `hThread`/`hProcess` and frees all `AllocHGlobal`/`OpenProcessToken` buffers in `finally`.
7. **Native Reader Handle Cleanup (`OpenDirectoryHandleReader.cs`, `TcpTableReader.cs`, `ModuleInspector.cs`, `ProcessControlNative.cs`, `NtProcessReader.cs:153-224, 677-724, 758-865`):** All inspected Win32 `OpenProcess`, `DuplicateHandle`, `CreateToolhelp32Snapshot`, `AllocHGlobal`, `FreeHGlobal`, and `CloseHandle` pairs are guarded in `try`/`finally`. (Note in `NtProcessReader.cs:832`: returning `true` on `WriteFile` jumps through `finally` where both `dupHandle` and `targetHandle` are properly closed.)
8. **FileSystemWatcher & Exit Monitor Disposal (`ProjectFolderGuardWorker.cs:1291-1320`, `DesktopAppTaskTracker.cs:964-989`, `AgentDiscoveryService.cs:408-437, 4473-4479, 5191-5209`):** All `FileSystemWatcher`, `Process`, `CancellationTokenSource`, and `Timer` resources are tracked and disposed cleanly on workspace removal/exit/service disposal.
9. **Audit Channel & IPC Broadcaster Bounds (`TelemetryAuditChannel.cs`, `IpcEventBroadcaster.cs`):** Telemetry persistence uses a non-blocking bounded `Channel<T>` (`FullMode = Wait` via `TryEnqueue`), and `IpcEventBroadcaster` applies per-send 1-second write timeouts and evicts stalled subscribers cleanly.
10. **McpProxy Fail-Closed Policy & Sus-Tool/Rug-Pull Inspection (`McpStdioInterceptor.cs:350-375`, `SusToolAndRugPullInspector.cs:33-424`, `DaemonPipeClient.cs:51-209`):** `McpStdioInterceptor` fails closed whenever the daemon is unreachable and `daemon.clean-exit` is not active (`L364-372`), and `SusToolAndRugPullInspector` uses compiled `Regex` with explicit `100 ms` timeouts + SHA-256 tool pinning.
11. **WinUI 3 Tray Hook/GDI Cleanup & XAML Resource Hygiene (`TrayMenuWindow.xaml.cs:264-284, 1389-1410`, `TraySubmenuWindow.xaml.cs:364-484`, `TrayIconService.cs:290-318`, `Converters/AegisConverters.cs`, `Styles/AegisTokens.xaml`):** Global `WH_MOUSE_LL`/`WH_KEYBOARD_LL` hooks, `SubclassWndProc`, `HICON`, `NOTIFYICONDATA`, and GDI `CreateSolidBrush`/`DeleteObject` handles are properly cleaned up; all 21 converters in `AegisConverters.cs` and `*Style` keys in `AegisTokens.xaml` are actively referenced in XAML.
12. **Telemetry & Crash-Path Shutdown Synchronization (`MainViewModel.cs:2120-2158`, `App.xaml.cs:512-661`):** `AllTelemetryCalls` (`500`), `RecentEvents` (`50`), `FilteredTelemetryCalls` (`200`), and `FilteredActivityLogRows` (`200`) are explicitly capped; `ShutdownApplicationAsync` awaits pipe/daemon cleanup cleanly off the UI thread, and `.Wait(TimeSpan)` calls in `ShutdownBackendSync` (`App.xaml.cs:643-656`) run off `SynchronizationContext` via `Task.Run` strictly on fatal crash/`ProcessExit` paths.
