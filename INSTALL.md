# Installing & Setting Up AegisX

This guide shows how to install `.NET 8 SDK`, set up Windows build tools, build AegisX, and debug common setup errors.

## 1. Install .NET 8 SDK (If You Don't Have `dotnet`)

Open PowerShell and check whether `.NET 8 SDK` is already installed:

```powershell
dotnet --list-sdks
```

If `dotnet` is not recognized or you do not see an `8.0.x` SDK in the list:

- **Option A — Quick install with Winget (recommended):**
  ```powershell
  winget install Microsoft.DotNet.SDK.8
  ```

- **Option B — Manual installer:**
  Download and run the **.NET 8.0 SDK** installer (`x64` or `Arm64`) from [Microsoft .NET 8 Downloads](https://dotnet.microsoft.com/download/dotnet/8.0).

After installing, **close and reopen PowerShell**, then verify:

```powershell
dotnet --info
```

You should see `.NET SDK 8.0.x` in the output.

## 2. Visual Studio / Build Tools (Optional)

You **do not need Visual Studio** to build or run AegisX—the `.NET 8 SDK` handles everything from the terminal using NuGet-restored packages (`Microsoft.WindowsAppSDK` and `Microsoft.Windows.SDK.BuildTools`).

Install **Visual Studio 2022** (or **Visual Studio Build Tools**) **only if** you want to debug in the IDE with `F5`, or if `dotnet build AegisX.sln` reports missing Windows SDK components:
- **.NET Desktop Development**
- **Windows application development** (or **Windows 11 SDK 10.0.22621.0+**)

## 3. Build & Run AegisX

From the repository folder:

1. **Build the backend solution:**
   ```powershell
   dotnet build backend/AegisX.Backend.sln
   ```

2. **Build the WinUI 3 desktop app:**
   ```powershell
   dotnet build AegisX.sln -p:Platform=x64 -c Debug
   ```
   *(Use `-p:Platform=ARM64` on ARM64 Windows devices.)*

3. **Start the app:**
   ```powershell
   .\bin\x64\Debug\net8.0-windows10.0.22621.0\AegisX.exe
   ```

---

## Troubleshooting and Debugging

### 1. `'dotnet' is not recognized` after installing
- **Why:** Terminals opened before installation do not have the updated `PATH`.
- **Fix:** Close all PowerShell/terminal windows, open a new terminal, and run `dotnet --version`. If it still fails, add `C:\Program Files\dotnet` to your Windows `PATH`.

### 2. Wrong version or missing SDK (`NETSDK1045` / SDK `8.0` not found)
- **Why:** Only the `.NET Runtime` (not the SDK) or an incompatible SDK is installed.
- **Fix:** Run `dotnet --list-sdks` and install the full **SDK**:
  ```powershell
  winget install Microsoft.DotNet.SDK.8
  ```

### 3. Build fails with file lock (`MSB3021` / `MSB3027`: locked by `AegisX.Daemon`)
- **Why:** A previous `AegisX.Daemon.exe` background process is still running.
- **Fix:** Stop the running daemon and rebuild:
  ```powershell
  Stop-Process -Name AegisX.Daemon -Force -ErrorAction SilentlyContinue
  dotnet build backend/AegisX.Backend.sln
  ```

### 4. WinUI build fails on `AnyCPU` or missing Windows SDK
- **Why:** `AegisX.sln` must be built with an explicit architecture (`x64` or `ARM64`), and requires the Windows SDK (`10.0.22621.0+`).
- **Fix:**
  1. Always pass `-p:Platform=x64` (or `-p:Platform=ARM64`):
     ```powershell
     dotnet build AegisX.sln -p:Platform=x64 -c Debug
     ```
  2. To inspect the exact MSBuild failure in detail:
     ```powershell
     dotnet build AegisX.sln -p:Platform=x64 -c Debug -v detailed > build-debug.log
     ```

### 5. NuGet package restore fails (`NU1101` / network errors)
- **Why:** Missing `nuget.org` package source or corrupted local cache.
- **Fix:**
  ```powershell
  dotnet nuget list source
  dotnet nuget add source https://api.nuget.org/v3/index.json -n nuget.org
  dotnet restore backend/AegisX.Backend.sln --no-cache --verbosity normal
  ```

### 6. App starts but daemon or shims behave unexpectedly
- **Run the daemon in a terminal with live logs:**
  ```powershell
  dotnet run --project backend/AegisX.Daemon -- --console-log
  ```
- **Inspect runtime log files under `%LOCALAPPDATA%\AegisX\logs\`:**
  - `daemon-*.log` — Named Pipe IPC, worker, and policy evaluation logs
  - `launchshim.log` — restricted-token CLI launcher diagnostics
  - `hookbridge.log` — pre-tool-use hook diagnostics
- **Verify backend health with tests:**
  ```powershell
  dotnet test backend/AegisX.Backend.sln --verbosity normal
  ```
