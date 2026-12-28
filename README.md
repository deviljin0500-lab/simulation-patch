# VODKA Simulation Patch — source

Standalone portable x64 Windows tool (GUI + CLI) that raises the GTA VI Xbox Series v1.0.2.1 simulation-step cap in RAM. Written in C# targeting .NET Framework 4.x (built into Windows 10/11); no PowerShell, installer, runtime download, or NuGet packages required.

## Files

- `VodkaSimulationPatch.cs` — complete implementation: Win32 P/Invoke, signature-based process/module detection, PE file check (`--check`), memory patching, GUI, and CLI.
- `VodkaSimulationPatch.manifest` — `asInvoker` + DPI-aware Win32 manifest embedded into the exe.
- `VodkaSimulationPatch.csproj` — MSBuild / Visual Studio project (Release|x64, `WinExe`).

## Build

Option 1 — single command (no Visual Studio needed):

```cmd
..\Build-VodkaSimulationPatch.cmd
```

Option 2 — MSBuild / Visual Studio:

```cmd
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe /p:Configuration=Release /p:Platform=x64 VodkaSimulationPatch.csproj
```

The output goes to `..\bin\Release\VodkaSimulationPatch.exe` (or `..\VodkaSimulationPatch.exe` with `Build-VodkaSimulationPatch.cmd`). Close any running `VodkaSimulationPatch.exe` before rebuilding, because Windows locks the exe while it runs.

## How it works

- Enumerates all processes and their mapped modules with `CreateToolhelp32Snapshot` + `Module32First/Next`, with no assumptions about process name, module name, install path, or Authenticode signature.
- Identifies the GTA VI 1.0.2.1 timing image by PE header (x64 PE32+) plus three instruction signatures at `0x01E0FC62`, `0x0224359A`, `0x02241FDB` and a finite float cap at `0x06159EC0`. Known compatible image sizes include `0x0B06D000` and `0x0B073000`.
- Reads the PE certificate table directory of the module's file (header only) to label it `[unsigned]` or `[signed]`.
- Writes only the 4-byte float at module base + `0x06159EC0`, using `VirtualProtectEx` + `WriteProcessMemory`, with readback verification and rollback on failure. Stock is `0.0666666701f` (66.67 ms); default patch is 150 ms.
- GUI auto-refreshes every 2 seconds and auto-applies when a near-stock/invalid cap is detected; custom valid caps (>= 100 ms) are left untouched. "Restore stock value" disables auto-apply.

## CLI

```
--list                      List detected compatible processes
--status [--pid N]          Read current cap
--apply <ms> [--pid N]      Apply cap (70..250 ms)
--restore [--pid N]         Restore stock 66.67 ms
--check <path>              Read-only PE compatibility check for any executable
--signed-only               Restrict detection to signed images
--help                      Show help
```
