# AegisX Multi-Agent Workspace Rules

## Source of Truth
- Architecture & transport contracts: `@backend/BACKEND_ARCHITECTURE.md`
- Database schema: `@backend/config/schema.sql`
- MCP client configuration format: `@backend/config/mcp-client.example.json`
- Inter-agent contracts & wiring: `@backend/AGENT_HANDOFF.md`
- Shared domain models & policy logic: `@AegisX.Core/` (`AegisModels.cs`, `PolicyEngine.cs`, `SecureGuardrailStore.cs`)
- Process isolation primitives: `@AegisX.Proxy/` (`JobObjectHost.cs`, `ProxyOptions.cs`)
- Desktop UI contract expectations: `@Client/ViewModels/MainViewModel.cs`

## Hard Constraints
- Target `net8.0-windows` for all backend projects.
- Manage all NuGet versions centrally in `@backend/Directory.Packages.props`; never add `Version="..."` to individual `.csproj` files.
- Strictly respect your agent file's **File Ownership** list. If you need a change outside your owned paths, document the request under `## Change Requests` in `backend/AGENT_HANDOFF.md` instead of editing another agent's files.
- Never read, log, or commit real `.env` files or secrets; only reference `.env.example`.

## Verification Gate
Before marking any task complete, run:
1. `dotnet build backend/AegisX.Backend.sln`
2. `dotnet test backend/AegisX.Backend.sln`