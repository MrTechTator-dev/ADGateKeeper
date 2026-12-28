# Changelog

All notable changes to **ADGateKeeper** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.2.0] - 2026-12-28

### Security & Anti-Tamper Overhaul
- **Non-Stoppable `SYSTEM` Service (`HardenedWindowsServiceLifetime`):**
  - Disabled `SERVICE_ACCEPT_STOP` and `SERVICE_ACCEPT_PAUSE_CONTINUE` (`CanStop = false`) at the Windows SCM level in `ADGateKeeperAgentService` so the **Stop** button is disabled in `services.msc` and Task Manager → Services, while keeping clean OS shutdown support.
- **Strict `SYSTEM`-Only Process & Service DACLs:**
  - Hardened `ProcessHardening.ProtectedSystemAdminSddl` to `D:P(A;;GA;;;SY)(A;;0x101400;;;BA)` — removing `PROCESS_TERMINATE`, `PROCESS_SUSPEND_RESUME`, `PROCESS_VM_WRITE`, and `WRITE_DAC` even from standard `BUILTIN\Administrators` handles while preserving full control strictly for `NT AUTHORITY\SYSTEM`.
  - Hardened `ADGateKeeperAgentService` SDDL to `D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)` so neither standard users nor local admin `sc stop` / `Stop-Service` commands can stop, reconfigure, or delete the service.
- **5-Layer Self-Healing Mutual Watchdog & Guardian Task:**
  - Configured Windows SCM failure recovery with `reset= 0 actions= restart/1000/restart/1000/restart/1000` and `failureflag 1` so any abnormal termination triggers 1-second infinite restart.
  - Added a **Mutual Watchdog Guard** inside the `SYSTEM`-hosted `ADGateKeeper.Agent.exe` (1.5s loop) that immediately restores `start= auto` and restarts `ADGateKeeperAgentService` if terminated, alongside `ADGateKeeperAgentService`'s upgraded **1.0-second** tamper-detecting Agent monitor.
  - Registered a boot/1-minute `NT AUTHORITY\SYSTEM` Guardian Scheduled Task (`\ADGateKeeper\WatchdogGuardian`) that guarantees automatic resurrection even if both processes are killed simultaneously.
  - Added an authenticated local Admin Named Pipe (`\\.\pipe\ADGateKeeper.Watchdog.Admin`, `SYSTEM` & `Administrators` ACL) used strictly by `ADGateKeeper-Agent-Setup.exe` / `Uninstall.exe` (`UNLOCK_AND_STOP`) and live API key rotation (`RELOAD_CONFIG`) so upgrades, uninstalls, and key rotations work cleanly with zero friction.

### Added
- **Custom Organization Branding & Logo Customization:**
  - Added **Organization Branding & Custom Logo** management under **Keys & Security** in the Web Command Center: customize the organization display title, choose from 6 built-in logo presets (*Shield*, *Corporate*, *Padlock*, *Global*, *Hexagon*, *Key Vault*), or upload any custom organization logo (`PNG`, `JPG`, `WebP`, `SVG` — automatically normalized to a crisp `256×256` transparent PNG).
  - Public `GET /api/v1/branding` & admin `POST /api/v1/admin/branding` APIs with SQLite auto-migration and live SSE (`branding_changed`) updates across the Web Login screen, Dashboard Sidebar, Browser Favicon, **Server Tray Desktop Widget (`ServerTray`)**, and **Endpoint Agent (`StatusWindow` & Full-Screen `BlockWindow`)** with local offline caching (`brand-logo.png`).

### Changed
- Bumped all Server, Agent, Watchdog Service, ServerTray, Installer, Web Dashboard, and documentation versions to **`1.2.0`**.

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
