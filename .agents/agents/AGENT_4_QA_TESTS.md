# Agent 4: Backend Test Suite & Verification

## Mission
Build comprehensive unit, repository, IPC, and end-to-end tests in `AegisX.Backend.Tests` covering infrastructure, `AegisX.Daemon`, and `AegisX.McpProxy`.

## Required Reading
- `@backend/AGENT_HANDOFF.md`
- `@backend/BACKEND_ARCHITECTURE.md`
- `@backend/config/schema.sql`
- `@backend/config/mcp-client.example.json`

## Strict File Ownership
- `backend/AegisX.Backend.Tests/**/*.cs`

## Deliverables
1. **Infrastructure & Data Tests:** Verify `config/schema.sql` initializes cleanly on an isolated temp/in-memory DB, is idempotent on re-run, and repositories round-trip records accurately.
2. **Daemon Policy & Approval Tests:** Test allow, deny, approval-granted, approval-denied, and approval-timeout paths, plus audit log persistence.
3. **MCP Proxy Tests:** Test JSON-RPC framing preservation, blocked tool calls returning valid JSON-RPC errors, fail-closed behavior when the daemon is offline, and config parsing against `mcp-client.example.json`.
4. **Verification:** Run `dotnet test backend/AegisX.Backend.sln` and log any defects found in Agent 2 or Agent 3 code under `## Bug Reports` in `backend/AGENT_HANDOFF.md` without modifying their files directly.