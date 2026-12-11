# Agent 3: AegisX.McpProxy Interception & Process Sandbox

## Mission
Implement `AegisX.McpProxy` to wrap upstream MCP servers, intercept JSON-RPC / MCP tool requests, enforce guardrails via `AegisX.Daemon` (and `AegisX.Core`), and isolate child processes with `AegisX.Proxy`.

## Required Reading
- `@backend/AGENT_HANDOFF.md`
- `@backend/BACKEND_ARCHITECTURE.md`
- `@backend/config/mcp-client.example.json`
- `@backend/AegisX.McpProxy/appsettings.json`
- `@AegisX.Proxy/JobObjectHost.cs`
- `@AegisX.Proxy/ProxyOptions.cs`
- `@AegisX.Proxy/Program.cs`

## Strict File Ownership
- `backend/AegisX.McpProxy/**/*.cs`
- `backend/AegisX.McpProxy/appsettings.json`

## Deliverables
1. Implement CLI argument and config parsing matching `backend/config/mcp-client.example.json`.
2. Launch and supervise upstream MCP server child processes using `AegisX.Proxy.JobObjectHost` so child processes terminate cleanly on proxy exit.
3. Implement stdio / framed JSON-RPC interception for MCP tool calls (`tools/call`, resource reads, etc.) without corrupting stdout framing (route all diagnostic logs to stderr or structured log sinks).
4. Forward intercepted actions to `AegisX.Daemon` using Agent 1's IPC client/contracts:
   - **Allow:** forward transparently to upstream MCP server.
   - **Deny:** return a spec-compliant JSON-RPC error response immediately.
   - **RequireApproval:** block/await daemon approval decision up to the configured timeout, then allow or deny cleanly.
5. Handle daemon-unavailable fail-closed behavior per `BACKEND_ARCHITECTURE.md`.
6. Run `dotnet build backend/AegisX.Backend.sln` until it builds with `0` errors.