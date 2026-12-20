# ADGateKeeper — Centralized Windows Concurrent Login Limiter

**ADGateKeeper** is a modern, database-backed enterprise replacement for Microsoft LimitLogin and fragile PowerShell flag-file scripts. It enforces concurrent Windows workstation login limits across Active Directory and workgroup endpoints using a centralized server, SQLite WAL database, real-time web console, server desktop tray monitor, Windows Startup Agent, tamper-resistant `SYSTEM` Watchdog Service, and standalone GUI/Silent installers.

---

## Architecture Overview

```
┌────────────────────────────────────────────────────────────────────────────┐
│                    ADGateKeeper Central Server                             │
│  ASP.NET Core 10 · Windows Service · SQLite WAL DB · SSE · Web Dashboard   │
│  + ADGateKeeper.ServerTray (Server System Tray Icon & Desktop Widget)      │
│  • Atomic per-user concurrency lock (prevents simultaneous login races)    │
│  • Hierarchical Policies: Machine > User > AD Group > Global Default       │
│  • Real-Time Network Disconnection Detection & Stale Session Reaper        │
│  • Multi-Admin Granular RBAC & Audit-Logged Encrypted API Key Reveal       │
│  • Real-Time Command Push (Force Sign-Out, Admin Messages) + Audit CSV     │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │ HTTPS / HTTP + X-Api-Key + SSE
          ┌──────────────────────────┴──────────────────────────┐
          ▼                                                     ▼
┌─────────────────────────────┐                       ┌─────────────────────────────┐
│  Endpoint PC #1             │                       │  Endpoint PC #2             │
│  • ADGateKeeper.Agent.exe   │                       │  • ADGateKeeper.Agent.exe   │
│    (All-Users Startup App)  │                       │    (All-Users Startup App)  │
│    - Instant check-in       │                       │    - Limit exceeded!        │
│    - Tray status & Lock/    │                       │    - Unclosable full-screen │
│      Unlock / Logoff hooks  │                       │      warning + countdown    │
│    - Admin API Key relink   │                       │    - WTSLogoffSession /     │
│      with UAC & hot-reload  │                       │      ExitWindowsEx logoff   │
│  • ADGateKeeperAgentService │                       │  • ADGateKeeperAgentService │
│    (SYSTEM Watchdog)        │                       │    (SYSTEM Watchdog)        │
│    - Auto-relaunches Agent  │                       │    - Enforces logoff if     │
│      if killed in Task Mgr  │                       │      user tampers           │
└─────────────────────────────┘                       └─────────────────────────────┘
```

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
| `docs/GPO-Deployment.md` | Enterprise Active Directory / GPO / SCCM rollout guide |

---

## Key Features

- **Database-Backed Atomic Concurrency Control**: Per-user locking + SQLite WAL ensures even simultaneous logins across multiple PCs cannot bypass the configured session limit.
- **Flexible Concurrent Session Limits**: Set global defaults (e.g., 1 session) or custom limits (e.g., 2, 3, or unlimited/exempt) per **Machine**, **User**, or **AD Security Group**.
- **Real-Time Network Disconnect & Crash Recovery**: Detects unplugged cables / lost network connectivity (marking endpoints `Network Disconnected` and Watchdog `Unreachable` with accurate UTC `Last Seen` times) and automatically releases stale sessions after the configured timeout.
- **Real Windows Session Integration**: Hooks `SessionLock`, `SessionUnlock`, `RemoteDisconnect`, `SessionLogoff`, and machine shutdown (`OnShutdown`) to free slots immediately upon sign-out.
- **Tamper-Resistant Watchdog**: Runs as `SYSTEM`, monitors interactive sessions via Win32 WTS APIs, automatically relaunches `ADGateKeeper.Agent.exe` if terminated via Task Manager, and hardens `agent-config.json` NTFS permissions to Read-Only for standard users.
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

*(Pushing a Git tag such as `v1.0.0` triggers `.github/workflows/release.yml` to automatically build, test, and attach both standalone installers to a GitHub Release.)*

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
