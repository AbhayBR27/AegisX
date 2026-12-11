# AegisX Backend Configuration & Dependencies (`backend/`)

This directory contains the **project scaffolding, NuGet dependency manifests, and runtime configuration templates** for the AegisX backend. No backend C# service/proxy source files have been implemented here yet.

## Contents

- `Directory.Build.props` — Shared .NET 8 (`net8.0-windows`) MSBuild properties (`x64`/`ARM64`, nullable enabled, deterministic builds).
- `Directory.Packages.props` — Central Package Management (`ManagePackageVersionsCentrally=true`) pinning all backend NuGet dependencies:
  - `Microsoft.Data.Sqlite` (`8.0.11`)
  - `Microsoft.Extensions.Hosting` (`8.0.1`)
  - `Microsoft.Extensions.Hosting.WindowsServices` (`8.0.1`)
  - `Microsoft.Extensions.FileSystemGlobbing` (`8.0.0`)
  - `System.IO.Pipes.AccessControl` (`5.0.0`)
  - `Serilog.Extensions.Hosting` (`8.0.0`), `Serilog.Sinks.Console` (`6.0.0`), `Serilog.Sinks.File` (`6.0.0`)
  - `Microsoft.NET.Test.Sdk` (`17.11.1`), `xunit` (`2.9.2`), `xunit.runner.visualstudio` (`2.8.2`)
- `AegisX.Backend.sln` — Backend solution linking `AegisX.Core`, `AegisX.Proxy`, `AegisX.Daemon`, `AegisX.McpProxy`, and `AegisX.Backend.Tests`.
- `AegisX.Daemon/` — Worker / Windows Service project configuration (`AegisX.Daemon.csproj`, `appsettings.json`, `appsettings.Development.json`, `Properties/launchSettings.json`).
- `AegisX.McpProxy/` — Stdio-to-Named-Pipe MCP proxy CLI project configuration (`AegisX.McpProxy.csproj`, `appsettings.json`).
- `AegisX.Backend.Tests/` — xUnit backend test project configuration (`AegisX.Backend.Tests.csproj`).
- `config/schema.sql` — SQLite WAL-mode schema for telemetry calls, session approvals, and active proxy tracking.
- `config/mcp-client.example.json` — Example MCP client configuration for wrapping downstream MCP servers via `AegisX.McpProxy.exe`.
- `.env.example` — Template environment variables for local daemon configuration.
- `BACKEND_ARCHITECTURE.md` — Full architecture and implementation blueprint.
