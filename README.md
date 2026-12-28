<p align="center">
  <a href="https://mrtechtator-dev.github.io/ADGateKeeper/">
    <img src="docs/assets/banner.svg" alt="ADGateKeeper — Centralized Windows Concurrent Login Limiter" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/MrTechTator-dev/ADGateKeeper/releases/latest">
    <img src="https://img.shields.io/github/v/release/MrTechTator-dev/ADGateKeeper?style=for-the-badge&color=10b981&label=Release" alt="Latest Release" />
  </a>
  <a href="https://github.com/MrTechTator-dev/ADGateKeeper/actions/workflows/release.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/MrTechTator-dev/ADGateKeeper/release.yml?branch=main&style=for-the-badge&label=CI%20Build" alt="CI Build Status" />
  </a>
  <a href="https://mrtechtator-dev.github.io/ADGateKeeper/">
    <img src="https://img.shields.io/badge/Website-Live%20Demo-2563eb?style=for-the-badge&logo=githubpages&logoColor=white" alt="Live Website & Simulator" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-0ea5e9?style=for-the-badge" alt="Windows x64" />
  <img src="https://img.shields.io/badge/.NET-10.0-6366f1?style=for-the-badge&logo=dotnet&logoColor=white" alt=".NET 10" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-334155?style=for-the-badge" alt="MIT License" />
  </a>
</p>

<p align="center">
  <a href="https://mrtechtator-dev.github.io/ADGateKeeper/#demo"><strong>Interactive Simulator</strong></a> ·
  <a href="https://github.com/MrTechTator-dev/ADGateKeeper/releases/latest"><strong>Download Installers</strong></a> ·
  <a href="#architecture-overview"><strong>Architecture</strong></a> ·
  <a href="#key-features"><strong>Features</strong></a> ·
  <a href="docs/GPO-Deployment.md"><strong>GPO Deployment</strong></a> ·
  <a href="CHANGELOG.md"><strong>Changelog</strong></a>
</p>

---

**ADGateKeeper** is a modern, database-backed enterprise replacement for Microsoft LimitLogin and fragile PowerShell flag-file scripts. It enforces concurrent Windows workstation login limits across Active Directory and workgroup endpoints using a centralized server, SQLite WAL database, real-time web console, server desktop tray monitor, tamper-resistant boot-time `SYSTEM` Watchdog Service & Endpoint Agent, kiosk block-screen lockdown, and standalone GUI/Silent installers.

---

## Architecture Overview

<p align="center">
  <img src="docs/assets/architecture.svg" alt="ADGateKeeper System Architecture Diagram" width="100%" />
</p>

---

## Project Structure

| Path | Description |
|------|-------------|
| `src/ADGateKeeper.Shared` | Shared API DTOs, configuration models, PBKDF2/JWT/AES-GCM API-key crypto helpers, identity normalizer |
| `src/ADGateKeeper.Server` | Central Server (ASP.NET Core 10 + EF Core SQLite WAL + Windows Service + Real-Time Admin Web Dashboard) |
| `src/ADGateKeeper.ServerTray` | Server-side Windows System Tray icon & desktop status widget with quick service controls |
| `src/ADGateKeeper.Agent` | Windows Startup WPF Desktop Agent (tray icon, unclosable block screen, countdown timer, Win32 logoff, SSE listener, UAC-elevated API key configuration) |
| `src/ADGateKeeper.AgentService` | Tamper-resistant `NT AUTHORITY\SYSTEM` Watchdog Windows Service (WTS session sync, auto-relaunch, shutdown cleanup) |
| `src/ADGateKeeper.Installer.Common` | Shared setup engine (Windows Service registration, Firewall rules, HKLM Run startup, ACL hardening, Add/Remove Programs) |
| `src/ADGateKeeper.Server.Installer` | Standalone GUI & Silent CLI Installer (`ADGateKeeper-Server-Setup.exe`) |
| `src/ADGateKeeper.Agent.Installer` | Standalone GUI & Silent CLI Installer (`ADGateKeeper-Agent-Setup.exe`) |
| `tests/ADGateKeeper.Tests` | Automated xUnit integration tests (concurrency races, policy hierarchy, stale reaping, network disconnect detection, RBAC, API key reveal, auth) |
| `scripts/Deploy-Agent-GPO.ps1` | Active Directory GPO Startup deployment script |
| `scripts/Sign-Release.ps1` | Authenticode code-signing helper for Publisher `MrTechTator-dev` (self-signed GPO or commercial CA) |
| `docs/GPO-Deployment.md` | Enterprise Active Directory / GPO / SCCM rollout guide |
| `docs/Code-Signing.md` | Enterprise Authenticode signing & Active Directory GPO Trusted Publishers guide |
| `docs/assets/` | Vector hero banner (`banner.svg`) and architecture diagram (`architecture.svg`) |
| `site/` | Official GitHub Pages website & interactive multi-PC login simulator |

---

## Key Features

- **Database-Backed Atomic Concurrency Control**: Per-user locking + SQLite WAL ensures even simultaneous logins across multiple PCs cannot bypass the configured session limit.
- **Flexible Concurrent Session Limits**: Set global defaults (e.g., 1 session) or custom limits (e.g., 2, 3, or unlimited/exempt) per **Machine**, **User**, or **AD Security Group**.
- **Real-Time Network Disconnect & Crash Recovery**: Detects unplugged cables / lost network connectivity (marking endpoints `Network Disconnected` and Watchdog `Unreachable` with accurate UTC `Last Seen` times) and automatically releases stale sessions after the configured timeout.
- **Real Windows Session Integration**: Hooks `SessionLock`, `SessionUnlock`, `RemoteDisconnect`, `SessionLogoff`, and machine shutdown (`OnShutdown`) to free slots immediately upon sign-out.
- **Enterprise `SYSTEM` Protection & Single-File Binary Locking**: `ADGateKeeperAgentService` runs from Windows boot with `CanStop = false` (`SERVICE_ACCEPT_STOP` disabled), a protected Service & Process DACL blocking standard users (`Access Denied` in Task Manager, `taskkill`, and `services.msc`), 1-second SCM `failureflag 1` auto-recovery, and a **mutual `SYSTEM` Watchdog** (`AgentService` ↔ `Agent`). Both endpoint binaries ship as **single-file self-contained EXEs** (zero loose `.dll` files to delete), guarded by pure managed `.NET` `FileShare.Read` active file locks and native `.NET` read-only NTFS permissions for standard users — with **zero** external scripting subprocesses in the installers for full enterprise antivirus / EDR compatibility.
- **Publisher Identity & Authenticode Code Signing (`MrTechTator-dev`)**: Embedded PE publisher metadata and Windows Apps & Features registration (`MrTechTator-dev`) across all binaries, plus built-in Authenticode signing support via `scripts/Sign-Release.ps1`, `build.ps1 -SignCertPath`, and GitHub Actions (`docs/Code-Signing.md`).
- **Custom Organization Branding & Logo**: Customize the organization name and logo (choose from 6 built-in presets or upload any company `PNG`/`JPG`/`SVG`/`WebP` logo) in **Keys & Security** — automatically synced live to the Web Login page, Command Center, Favicon, Server Tray Widget, and every Windows Endpoint Agent (`StatusWindow` & `BlockWindow`).
- **Kiosk Block-Screen Lockdown**: When a user's login is blocked under `Enforce` mode, ADGateKeeper installs a low-level keyboard hook (`WH_KEYBOARD_LL`) blocking `Win`, Start Menu, `Win+Tab` / `Win+Ctrl+Arrows/D` (virtual desktop switching/creation), `Alt+Tab`, `Alt+Esc`, `Ctrl+Shift+Esc`, `Ctrl+Esc`, and `Alt+F4`; covers all monitors with opaque topmost overlays; hides/disables taskbars; and neutralizes `Ctrl+Alt+Del` Task Manager/Lock via user-scoped Windows policy (`HKU\<SID>\...\Policies\System`) with automatic restoration on unblock, logoff, or crash recovery. *(Windows reserves the kernel `Ctrl+Alt+Del` SAS interrupt itself, so removing Task Manager and Lock from the SAS screen while continuing the forced `WTSLogoffSession` countdown prevents bypass without requiring a kernel driver.)*
- **Hierarchical Policy Engine**:
  1. **Machine** rules (e.g., exempt `RDS-*` terminal servers or jump boxes)
  2. **User** overrides (e.g., `CORP\jdoe` max 2)
  3. **Active Directory Group** rules (e.g., `Domain Admins` exempt, `IT-Support` max 3)
  4. **Global Default** (default max 1 concurrent login)
- **Enforcement & Safety Modes**:
  - `Enforce`: Full-screen unclosable warning + countdown + native Win32 forced logoff.
  - `WarnOnly`: Audit mode that displays the warning and logs violations without logging users off.
  - `AllowSelfDisconnect` (optional per policy): Lets users click **"Sign Out Other PC & Continue Here"** to remotely close their previous workstation session.
  - `FailOpen` / `FailClosed`: Configurable behavior when the central server is unreachable.
- **Multi-Admin Granular RBAC & API Key Security**:
  - Create additional dashboard administrators using preset roles (`SuperAdmin`, `Operator`, `Auditor`) or granular per-feature `Custom` permissions.
  - Optional full-privilege admin toggle to allow audit-logged **View** & **Copy** of AES-GCM encrypted Agent API keys directly from the web dashboard.
- **Admin-Elevated Endpoint Key Rotation & Hot-Reload**:
  - Relink already-deployed endpoints to a new API key or server URL from the Agent Status window or Tray menu (**Configure / API Key (Admin)**, UAC-elevated) with instant live hot-reload — or push rotations silently across endpoints via elevated CLI:
    ```powershell
    "C:\Program Files\ADGateKeeper\Agent\ADGateKeeper.Agent.exe" --set-config --server-url "http://<SERVER_IP>:5443" --api-key "adgk_<NEW_KEY>"
    ```
- **Server Tray Monitor & Desktop Widget**: Monitor server health, active sessions, online/offline endpoints, and restart or open the dashboard directly from the server's Windows system tray.

---

## Building From Source

Requires [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on Windows x64:

```powershell
.\build.ps1
```

This runs all xUnit tests, publishes the Server, Server Tray Monitor, Endpoint Agent, and Watchdog Service, embeds the payloads, and outputs two self-contained zero-prerequisite installers into `dist\`:
- `dist\ADGateKeeper-Server-Setup.exe`
- `dist\ADGateKeeper-Agent-Setup.exe`

*(Pushing a Git tag such as `v1.4.0` triggers `.github/workflows/release.yml` to automatically build, test, optionally Authenticode-sign, and attach both standalone installers to a GitHub Release. See [CHANGELOG.md](CHANGELOG.md) and [docs/Code-Signing.md](docs/Code-Signing.md).)*

---

## Quick Start & Deployment

1. **Install the Central Server**:
   - Download `ADGateKeeper-Server-Setup.exe` from [Releases](../../releases) (or build via `.\build.ps1`) and run it as Administrator on your management server.
   - Open `http://localhost:5443` and sign in with your configured admin credentials (default: `admin` / `Admin@12345!`).
2. **Install Endpoint Agents**:
   - Interactive GUI: Run `ADGateKeeper-Agent-Setup.exe` on Windows workstations, enter the server URL (`http://<SERVER_IP>:5443`) and Agent API key, test the connection, and click **Install Agent**.
   - Silent GPO / SCCM / Intune Rollout:
     ```powershell
     ADGateKeeper-Agent-Setup.exe /silent /server-url="http://<SERVER_IP>:5443" /api-key="<YOUR_API_KEY>" /fail-mode=FailOpen /watchdog=true
     ```
   - See [docs/GPO-Deployment.md](docs/GPO-Deployment.md) for Active Directory Group Policy deployment steps.
3. **Safe Single-PC Testing (Simulation Mode)**:
   - Use the **Simulate Login** tool in the Web Dashboard, or launch simulated agents from PowerShell without signing out of Windows:
     ```powershell
     # PC #1 (Allowed)
     .\dist\Agent\ADGateKeeper.Agent.exe --simulate --override-user "CORP\jdoe" --override-machine "WKSTN-01" --show-status

     # PC #2 (Blocked — displays full-screen block window safely in Simulation Mode)
     .\dist\Agent\ADGateKeeper.Agent.exe --simulate --override-user "CORP\jdoe" --override-machine "WKSTN-02"
     ```

---

## License

Licensed under the [MIT License](LICENSE).
