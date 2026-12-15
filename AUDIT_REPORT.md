# AegisX Full-Application Audit Report (Pass 3 Complete)

**Audit Scope:** `AegisX` (WinUI 3 Client), `AegisX.Core`, `AegisX.Proxy`, `backend/AegisX.Daemon`, `backend/AegisX.McpProxy`, `backend/AegisX.HookBridge`, `backend/AegisX.LaunchShim`, `backend/AegisX.Backend.Tests`, NuGet/CPM hygiene, and repository cleanliness.  
**Current Status:** All **5 `[HIGH]`** findings (`[HIGH-01]`–`[HIGH-05]`), **4 `[MEDIUM]`** findings (`[MEDIUM-01]`–`[MEDIUM-04]`), and **4 `[LOW]`** findings (`[LOW-01]`–`[LOW-04]`) have been fixed and verified with `0 Warning(s)` across Debug, Release, and WinUI `x64 Debug` analyzer builds and `220/220` passing tests.

---

## 1. Executive Summary

### Baseline Build, Analyzer, Test & Vulnerability Status
| Check | Command | Result |
| --- | --- | --- |
| Backend Build + .NET Analyzers (`Debug`) | `dotnet build backend/AegisX.Backend.sln -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest --disable-build-servers` | **Passed** (`rc=0`, `0 Warning(s)`, `0 Error(s)`) |
| Backend Build + .NET Analyzers (`Release`) | `dotnet build backend/AegisX.Backend.sln -c Release /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest --disable-build-servers` | **Passed** (`rc=0`, `0 Warning(s)`, `0 Error(s)`) |
| WinUI 3 Build + .NET Analyzers | `dotnet build AegisX.sln -p:Platform=x64 -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest --disable-build-servers` | **Passed** (`rc=0`, `0 Warning(s)`, `0 Error(s)`) |
| Backend Security & Unit Tests | `dotnet test backend/AegisX.Backend.sln --no-build` | **Passed** (`Failed: 0, Passed: 220, Skipped: 0, Total: 220`) |
| Backend NuGet Vulnerabilities | `dotnet list backend/AegisX.Backend.sln package --vulnerable --include-transitive` | **Clean** (0 vulnerable packages across all 7 backend/test projects) |
| WinUI NuGet Vulnerabilities | `dotnet list AegisX.csproj package --vulnerable --include-transitive` | **Clean** (0 vulnerable packages) |
| Central Package Management | `backend/Directory.Packages.props` vs `backend/*/*.csproj` | **Compliant** (`0` per-csproj `Version="..."` overrides; `0` `bundle_e_sqlite3` vs `bundle_e_sqlcipher` conflicts) |

### Findings Summary by Severity
| Severity | Count | Status |
| --- | --- | --- |
| **Critical** | **0** | Pass 2 Queue (None) |
| **High** | **5** | **5 `[FIXED]` in Pass 2** |
| **Medium** | **4** | **4 `[FIXED]` in Pass 3** |
| **Low** | **4** | **4 `[FIXED]` in Pass 3** |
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

### [MEDIUM-01] `[FIXED]` Local Activation Pipe Missing Explicit `Deny NetworkSid` & Unbounded Line Read
- **Status:** `[FIXED]`
- **Modified Files:** `App.xaml.cs`
- **Verification:** `dotnet build AegisX.sln -p:Platform=x64 -c Debug /p:EnableNETAnalyzers=true /p:AnalysisLevel=latest` (`0 Warning(s)`, `0 Error(s)`)
- **Resolution Summary:** Added explicit `PipeAccessRule(NetworkSid, FullControl, AccessControlType.Deny)` alongside the current-user `Allow` rule in `RunActivationPipeLoopAsync`, and replaced unbounded `StreamReader.ReadLineAsync` with `ReadBoundedActivationLineAsync` capping activation frames at `64 KiB` using pooled 4 KiB read chunks.

### [MEDIUM-02] `[FIXED]` Accidental Empty `.cs`-Named Directories & Empty Placeholder Folders in Repo Tree
- **Status:** `[FIXED]`
- **Removed Empty Directories:**
  - `backend/AegisX.McpProxy/IDownstreamTransport.cs`
  - `backend/AegisX.McpProxy/Transport/SynchronizedLineWriter.cs backend/AegisX.McpProxy/SynchronizedLineWriter.cs`
  - `backend/AegisX.Daemon/Configuration/AegisOptions.cs backend/AegisX.Daemon/AegisOptions.cs`
  - `.claude`, `.codex`, `.cursor`, `.gemini`, `.windsurf`
- **Preserved:** `Models/` (explicitly declared via `<Folder Include="Models\" />` in `AegisX.csproj`).

### [MEDIUM-03] `[FIXED]` Hot-Path Dynamic Glob Regex Construction & Uncached Regex Without Timeout in `AegisX.Core`
- **Status:** `[FIXED]`
- **Modified Files:** `AegisX.Core/PolicyEngine.cs`, `AegisX.Core/ToolActionMapper.cs`, `backend/AegisX.Backend.Tests/SecurityHardeningBaselineTests.cs`
- **Tests:** `PolicyEngine_And_ToolActionMapper_CacheAndBoundHotPathRegexEvaluation` (`SecurityHardeningBaselineTests`)
- **Resolution Summary:** Cached compiled glob `Regex` objects in `PolicyEngine.MatchesPathGlob` (`GetOrCompileGlobRegex`, bounded at `MaxGlobRegexCacheEntries = 512`), and converted `ToolActionMapper` to `partial class` using `[GeneratedRegex]` helpers (`PosixShellCommandRegex`, `PowerShellCommandRegex`) with `100 ms` timeouts.

### [MEDIUM-04] `[FIXED]` Unbounded `_dnsCache` & Per-Tick SQLite Queries on `35 ms–150 ms` Agent Discovery Loop
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.Daemon/Data/ActiveProxyRepository.cs`, `backend/AegisX.Daemon/Services/AgentDiscoveryService.cs`, `backend/AegisX.Backend.Tests/SecurityHardeningBaselineTests.cs`
- **Tests:** `ActiveProxyRepository_CachesListReadsInMemoryAndInvalidatesOnMutations` and `AgentDiscoveryService_DnsCache_PrunesExpiredAndCapsCapacityAt1024` (`SecurityHardeningBaselineTests`), plus `InfrastructureAndDataTests.ActiveProxyRepository_RoundTripsUpsertHeartbeatDeleteAndPrune`
- **Resolution Summary:** Added atomic in-memory `_cachedList` caching + `IDisposable` gate cleanup directly inside `ActiveProxyRepository` (eliminating SQLite `ListAsync` reads on 35–150 ms ticks while staying consistent on every `Upsert`/`UpdateHeartbeat`/`Delete`/`DeleteAll`/`PruneStale`), and added expiration pruning + `MaxDnsCacheEntries = 1024` eviction to `AgentDiscoveryService._dnsCache`.

### [LOW-01] `[FIXED]` Per-Call Managed Byte/Char Array Allocations in Native Process Inspection Helpers
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.Daemon/Native/NtProcessReader.cs`, `backend/AegisX.Daemon/Native/OpenDirectoryHandleReader.cs`, `backend/AegisX.Daemon/Native/ModuleInspector.cs`
- **Resolution Summary:** Converted fixed-size pointer/header `ReadProcessMemory` reads (`TryReadPointer64`/`32`, `UNICODE_STRING` headers) to zero-heap `stackalloc` + `ref byte` P/Invoke overloads with `BinaryPrimitives`, and pooled variable/large `byte[]`/`char[]`/`IntPtr[]` buffers via `ArrayPool<T>.Shared` with `try`/`finally` returns (zero `unsafe` code enabled).

### [LOW-02] `[FIXED]` `KernelProcessGraphService.EvictPid` Omits `_initialShellCwd` Removal
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.Daemon/Services/KernelProcessGraphService.cs`
- **Resolution Summary:** Added `_initialShellCwd.TryRemove(pid, out _);` inside `EvictPid(int pid)`.

### [LOW-03] `[FIXED]` Undisposed Debounce `CancellationTokenSource` in `MainViewModel.QueueTelemetrySearchRefresh`
- **Status:** `[FIXED]`
- **Modified Files:** `ViewModels/MainViewModel.cs`
- **Resolution Summary:** Disposes debounced search `CancellationTokenSource` instances in their task `finally` blocks after `Interlocked.CompareExchange`, and cancels/disposes `_telemetrySearchCts` cleanly in `MainViewModel.Shutdown()`.

### [LOW-04] `[FIXED]` Unused IPC Constant & Dead Private Helper Method
- **Status:** `[FIXED]`
- **Modified Files:** `backend/AegisX.Daemon/Contracts/IpcWireContracts.cs`, `backend/AegisX.Daemon/Services/WorkspacePolicyService.cs`
- **Resolution Summary:** Removed unused `IpcMessageTypes.DetectedAgentsUpdated` and dead private helper `WorkspacePolicyService.ResolvePreferredAgentName`, preserving `TelemetryAppended`, `WorkspaceAutoGuard`, and `WorkspaceMcpConfig` for backwards compatibility.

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
