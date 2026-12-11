# Agent 1: Backend Infrastructure & Data Foundation

## Mission
Build the shared backend infrastructure for **AegisX** so `AegisX.Daemon`, `AegisX.McpProxy`, and `AegisX.Backend.Tests` compile cleanly, share typed contracts, load configuration safely, initialize storage from `backend/config/schema.sql`, and expose the IPC/hosting plumbing defined in `backend/BACKEND_ARCHITECTURE.md`.

## Required Reading (Read Before Editing)
- `@backend/BACKEND_ARCHITECTURE.md`
- `@backend/README.md`
- `@backend/AegisX.Backend.sln`
- `@backend/Directory.Build.props`
- `@backend/Directory.Packages.props`
- `@backend/.env.example`
- `@backend/config/schema.sql`
- `@backend/config/mcp-client.example.json`
- `@backend/AegisX.Daemon/AegisX.Daemon.csproj`
- `@backend/AegisX.Daemon/appsettings.json`
- `@backend/AegisX.Daemon/appsettings.Development.json`
- `@backend/AegisX.McpProxy/AegisX.McpProxy.csproj`
- `@backend/AegisX.McpProxy/appsettings.json`
- `@AegisX.Core/` (`AegisModels.cs`, `PolicyEngine.cs`, `SecureGuardrailStore.cs`)
- `@AegisX.Proxy/` (`JobObjectHost.cs`, `ProxyOptions.cs`)
- `@Client/ViewModels/MainViewModel.cs`

## Strict File Ownership (ONLY Edit These Paths)
- `backend/AegisX.Backend.sln`
- `backend/Directory.Build.props`
- `backend/Directory.Packages.props`
- `backend/AegisX.Daemon/AegisX.Daemon.csproj`
- `backend/AegisX.McpProxy/AegisX.McpProxy.csproj`
- `backend/AegisX.Backend.Tests/AegisX.Backend.Tests.csproj`
- `backend/AegisX.Daemon/Infrastructure/**`
- `backend/AegisX.Daemon/Data/**`
- `backend/AegisX.Daemon/Contracts/**`
- `backend/AegisX.Daemon/Configuration/**`
- `backend/AGENT_HANDOFF.md`

> **Do NOT implement** daemon endpoint/business logic (`Services/`, `Endpoints/`, `Program.cs` route handlers), MCP proxy message handling (`AegisX.McpProxy/*.cs`), or test suites (`AegisX.Backend.Tests/*.cs`). Leave those for Agents 2, 3, and 4.

## Deliverables
1. **Solution & Project Wiring**
   - Link `AegisX.Core` and `AegisX.Proxy` as project references where required by `BACKEND_ARCHITECTURE.md` (do not duplicate models from `AegisX.Core` or process isolation from `AegisX.Proxy`).
   - Add all required NuGet packages centrally in `backend/Directory.Packages.props` (e.g., hosting, logging, SQLite/Dapper or EF Core, JSON/IPC, xUnit/testing packages) and reference them without versions in `.csproj` files.
   - Ensure all backend projects target `net8.0-windows` consistently.

2. **Configuration, Environment & Options**
   - Create strongly typed options classes under `backend/AegisX.Daemon/Configuration/` bound to `appsettings.json`, `appsettings.Development.json`, and environment variables documented in `.env.example`.
   - Include startup options validation (`ValidateOnStart`) so misconfigured paths, pipe names, ports, or DB paths fail fast with clear error messages.

3. **Database & Storage Infrastructure**
   - Implement schema bootstrapper / migration runner under `backend/AegisX.Daemon/Data/` that executes `backend/config/schema.sql` idempotently on startup.
   - Implement connection factory, WAL/journal configuration (if SQLite), and repository interfaces + base implementations covering every table in `config/schema.sql`.
   - Integrate with `AegisX.Core`'s `SecureGuardrailStore` where specified by `BACKEND_ARCHITECTURE.md`.

4. **Shared IPC / API Contracts & DI Extensions**
   - Define request/response DTOs and service interfaces under `backend/AegisX.Daemon/Contracts/` matching both `BACKEND_ARCHITECTURE.md` and `Client/ViewModels/MainViewModel.cs`.
   - Add an `InfrastructureServiceCollectionExtensions.cs` (`AddAegisInfrastructure(...)`) extension method so Agent 2 can wire everything into `AegisX.Daemon/Program.cs` with one call.
   - Configure structured logging, health checks, and graceful shutdown hooks.

5. **Handoff Specification (`backend/AGENT_HANDOFF.md`)**
   - Document exact namespaces, DI registration calls, repository interfaces, DTO schemas, IPC channel/pipe/port names, and database path conventions for Agents 2, 3, and 4.

## Execution Protocol
1. First output a concise implementation plan artifact listing every package and file you will create/modify, and pause for approval.
2. After approval, implement all deliverables cleanly.
3. Verify with:
   - `dotnet restore backend/AegisX.Backend.sln`
   - `dotnet build backend/AegisX.Backend.sln`
4. Do not finish until `dotnet build` exits with `0` errors and `backend/AGENT_HANDOFF.md` is written.