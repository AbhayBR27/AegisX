# Stage 1: Restore & Build (with Roslyn Analyzers)
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

COPY AegisX.Core/AegisX.Core.csproj AegisX.Core/
COPY AegisX.Proxy/AegisX.Proxy.csproj AegisX.Proxy/
COPY backend/Directory.Build.props backend/
COPY backend/Directory.Packages.props backend/
COPY backend/AegisX.Backend.sln backend/
COPY backend/AegisX.Daemon/AegisX.Daemon.csproj backend/AegisX.Daemon/
COPY backend/AegisX.McpProxy/AegisX.McpProxy.csproj backend/AegisX.McpProxy/
COPY backend/AegisX.HookBridge/AegisX.HookBridge.csproj backend/AegisX.HookBridge/
COPY backend/AegisX.LaunchShim/AegisX.LaunchShim.csproj backend/AegisX.LaunchShim/
COPY backend/AegisX.Backend.Tests/AegisX.Backend.Tests.csproj backend/AegisX.Backend.Tests/
COPY backend/AegisX.Core.Tests/AegisX.Core.Tests.csproj backend/AegisX.Core.Tests/

RUN dotnet restore backend/AegisX.Backend.sln -p:EnableWindowsTargeting=true

COPY . .
RUN dotnet build backend/AegisX.Backend.sln \
    -c Release --no-restore \
    -p:EnableWindowsTargeting=true \
    -p:EnableNETAnalyzers=true \
    -p:AnalysisLevel=latest

# Stage 2: Publish AegisX.Core & confirm no debug symbols leaked
FROM build AS publish
RUN dotnet publish AegisX.Core/AegisX.Core.csproj -c Release --no-restore -o /app/publish \
    && rm -f /app/publish/*.pdb

# Stage 3: Minimal Non-Root Runtime Image
FROM mcr.microsoft.com/dotnet/runtime:8.0 AS runtime
WORKDIR /app

COPY --from=publish --chown=$APP_UID:$APP_UID /app/publish .
USER $APP_UID

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD test -f /app/AegisX.Core.dll || exit 1

CMD ["sh", "-c", "test -f /app/AegisX.Core.dll && echo 'AegisX.Core runtime image OK (non-root)' && ls -1 /app"]