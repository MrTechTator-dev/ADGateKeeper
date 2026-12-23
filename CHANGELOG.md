# Changelog

All notable changes to **ADGateKeeper** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] - 2026-12-23

### Security & Tamper-Resistance
- **Boot-Time `NT AUTHORITY\SYSTEM` Agent Execution (Non-Terminatable by Standard Users):**
  - `ADGateKeeperAgentService` starts automatically at system boot and launches `ADGateKeeper.Agent.exe` into every active interactive desktop session under the `NT AUTHORITY\SYSTEM` security context (retargeted via `TokenSessionId`) rather than the logged-in user's token.
  - Applied a protected process DACL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`) at both process creation (`SECURITY_ATTRIBUTES`) and runtime (`SetSecurityInfo`) on `ADGateKeeper.Agent.exe` and `ADGateKeeper.AgentService.exe` — normal users receive **Access Denied** if they attempt to end the process or process tree via Task Manager, `taskkill`, or PowerShell. Only elevated Administrators or `SYSTEM` can stop or uninstall the agent.
  - Hardened the `ADGateKeeperAgentService` Windows Service DACL (`sc.exe sdset`) so interactive standard users have read-only status access and cannot stop, pause, reconfigure, or delete the service.
  - Upgraded the Watchdog Service to a **1.5-second fast local session protection loop** that validates executable path and `SYSTEM` ownership (preventing user process spoofing) and removes legacy user-mode `HKLM\...\Run` startup entries when the Watchdog Service is enabled.
  - Updated `WindowsSessionHelper` to query the real logged-in desktop user's identity, SID, and Active Directory security groups via `WTSQueryUserToken` while running as `SYSTEM`.
  - Added native **Windows Administrator Credential Verification** (`CredUIPromptForWindowsCredentials` + `LogonUser` + UAC `TokenLinkedToken` Administrators check) whenever **"Configure / API Key (Admin)"** is clicked on the `SYSTEM`-hosted agent UI, preventing privilege escalation by normal users.
  - Added UIPI message filtering (`ChangeWindowMessageFilter`) and `TaskbarCreated` watcher in `TrayIconManager` plus a cross-integrity `ShowStatus` event so tray clicks and Start Menu shortcuts work seamlessly from Medium-integrity desktops to the `SYSTEM` Agent.

- **Kiosk-Grade Block-Screen Desktop Lockdown (`KioskLockdownManager`):**
  - Installed a global Win32 low-level keyboard hook (`WH_KEYBOARD_LL`) while an enforced block screen is active, blocking **Start Menu** (`Win`, `Ctrl+Esc`), **Virtual Desktop switching & creation** (`Win+Tab`, `Win+Ctrl+Left/Right/D`), **Task Switcher** (`Alt+Tab`, `Alt+Esc`), **Task Manager shortcut** (`Ctrl+Shift+Esc`), and window-close shortcuts (`Alt+F4`, `Alt+Space`).
  - Added **multi-monitor opaque blackout overlays** covering every attached display (DPI-aware) and temporarily disabled/hidden primary and secondary Windows Taskbars (`Shell_TrayWnd` / `Shell_SecondaryTrayWnd`) while blocked.
  - **Neutralized `Ctrl+Alt+Del` Task Manager Escape:** Because Windows' kernel reserves the physical `Ctrl+Alt+Del` Secure Attention Sequence (SAS), ADGateKeeper automatically sets `DisableTaskMgr = 1`, `DisableLockWorkstation = 1`, and `DisableChangePassword = 1` in `HKU\<UserSID>\Software\Microsoft\Windows\CurrentVersion\Policies\System` during an enforced block — removing Task Manager and Lock from the `Ctrl+Alt+Del` screen — while keeping the logoff countdown running and cleanly restoring the exact previous registry values upon unblock, logoff, or crash recovery.
  - Added a 250ms topmost/focus re-assertion guard and active `Taskmgr` termination while blocked.
  - Made `BlockWindow` fully opaque (removing layered transparency) for stronger visual occlusion and reliable rendering on VMs/RDP.

### Changed
- Updated all Server, Agent, Watchdog Service, Installer, and Web Dashboard version strings to **`1.1.0`** via centralized `ProductVersion.Current`.
- Updated `ADGateKeeper-Agent-Setup.exe` wizard defaults to boot-time `SYSTEM` Watchdog protection (automatically removing legacy user-mode `HKLM\...\Run` entries on upgrade).
- Updated `README.md` and `docs/GPO-Deployment.md` to reflect `v1.1.0`.

---

## [1.0.0] - 2026-12-20

### Added
- **Central Server (`ADGateKeeper.Server`)**: ASP.NET Core 10 + EF Core SQLite WAL database, atomic per-user concurrency locks, hierarchical policy engine (`Machine > User > AD Group > Global Default`), real-time SSE Web Command Center, Force Sign-Out, Admin Messages, searchable Audit Log with CSV export, and Simulate Login tool.
- **Server Tray Monitor (`ADGateKeeper.ServerTray`)**: Windows system tray icon and desktop status widget with quick service controls.
- **Endpoint Agent & Watchdog (`ADGateKeeper.Agent` & `ADGateKeeper.AgentService`)**: Real-time Windows logon verification, Lock/Unlock/Disconnect/Logoff hooks, full-screen countdown block screen with optional Self-Disconnect, network disconnection detection (`Network Disconnected` / `Unreachable`), and admin-elevated API key relinking (`--configure` GUI and `--set-config` CLI with hot-reload).
- **Multi-Admin Granular RBAC & API Key Management**: Preset roles (`SuperAdmin`, `Operator`, `Auditor`) and custom per-feature permissions, plus full-privilege toggle for audit-logged AES-GCM encrypted API key viewing & copying.
- **Standalone Installers**: Self-contained `win-x64` GUI & Silent CLI installers (`ADGateKeeper-Server-Setup.exe` and `ADGateKeeper-Agent-Setup.exe`) with Add/Remove Programs uninstallers and automated GitHub Actions release pipeline.
