# Agent 2: AegisX.Daemon Service & Policy Host

## Mission
Implement the core `AegisX.Daemon` background host, IPC/API endpoints, policy evaluation workflow, human-in-the-loop approval queue, and audit logging on top of Agent 1's infrastructure.

## Required Reading
- `@backend/AGENT_HANDOFF.md`
- `@backend/BACKEND_ARCHITECTURE.md`
- `@AegisX.Core/PolicyEngine.cs`
- `@AegisX.Core/AegisModels.cs`
- `@Client/ViewModels/MainViewModel.cs`
- `@Client/Views/ApprovalDialog.xaml.cs`

## Strict File Ownership
- `backend/AegisX.Daemon/Program.cs`
- `backend/AegisX.Daemon/Services/**`
- `backend/AegisX.Daemon/Endpoints/**` (or `Controllers/**` / `Ipc/**` per `BACKEND_ARCHITECTURE.md`)
- `backend/AegisX.Daemon/Workers/**`

## Deliverables
1. Wire `Program.cs` using Agent 1's `AddAegisInfrastructure(...)` extension and host lifecycle (Windows Service / console dual-mode as specified in `BACKEND_ARCHITECTURE.md`).
2. Implement policy evaluation service delegating to `AegisX.Core.PolicyEngine` and persisting decisions to the audit repository.
3. Implement the pending approval queue (create, list, approve/deny, timeout/expiry) matching the fields expected by `MainViewModel.cs` and `ApprovalDialog`.
4. Implement project/folder registration and rule CRUD endpoints matching `ProjectsRulesPage` and `RegisterFolderDialog`.
5. Expose agent monitor telemetry/status streams matching `AgentMonitorPage` and `DashboardPage`.
6. Run `dotnet build backend/AegisX.Backend.sln` until it builds with `0` errors.