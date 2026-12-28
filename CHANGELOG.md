# Changelog

All notable changes to **ADGateKeeper** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.4.0] - 2026-12-28

### Installer Renovation & Endpoint Security Compatibility
- **100% Native `.NET` / Win32 Installer Architecture (Zero External Scripting Subprocesses):**
  - Eliminated all external `powershell.exe`, `schtasks.exe`, `takeown.exe`, and `icacls.exe` calls from both installers and the Watchdog Service, resolving endpoint security Behavior Detection false positives (`PDM:Exploit.Win32.Generic.nblk`) that previously terminated and rolled back installations.
  - Replaced Start Menu shortcut creation with native Win32 COM (`IShellLinkW` / `IPersistFile`).
  - Replaced external ACL commands with native `.NET` `DirectorySecurity` / `FileSecurity` (`SYSTEM` & `Administrators` Full Control, Standard Users Read & Execute only), while retaining single-file self-contained Agent/Watchdog binaries (zero loose DLLs), pure managed `.NET` `FileShare.Read` active file locks, non-stoppable `CanStop = false` service lifetime, 1-second SCM auto-recovery (`failureflag 1`), mutual `SYSTEM` Watchdog, and standard-user Process/Service DACL immunity.
  - Clean in-place upgrades and uninstalls now complete reliably with full **Installation Complete!** confirmation screens.

### Added — Publisher Identity & Authenticode Signing (`MrTechTator-dev`)
- **Publisher Metadata Everywhere:** Updated `Directory.Build.props` (`Company`, `Authors`, `Copyright`, `RepositoryUrl`), installer UI branding, and Windows Apps & Features registration (`Publisher` = `MrTechTator-dev`, `URLInfoAbout`) across all 9 projects.
- **Turnkey Authenticode Code-Signing Pipeline:** Added `scripts/Sign-Release.ps1` (supports generating a 5-year SHA-256 `CN=MrTechTator-dev` enterprise certificate + `.cer` for Active Directory GPO trust or signing with any commercial `.pfx`), optional `-SignCertPath` / `-SignThumbprint` flags in `build.ps1`, optional `CODESIGN_PFX_BASE64` / `CODESIGN_PFX_PASSWORD` signing in `.github/workflows/release.yml`, `.gitignore` protection for `*.pfx`/`*.p12`/`certs/`, and `docs/Code-Signing.md`.

---

## [1.3.2] - 2026-12-28

### Fixed
- **Automatic `SYSTEM` Service Unlock During Upgrades/Uninstalls (Fixes `sc.exe CreateService FAILED 1073`):**
  - Fixed an upgrade/uninstall failure (`[SC] CreateService FAILED 1073: The specified service already exists`) when running `ADGateKeeper-Agent-Setup.exe` over a stopped `SYSTEM`-hardened `ADGateKeeperAgentService` whose SDDL denies `WRITE_DAC`/`DELETE` to `BUILTIN\Administrators`.
  - Added `SetupEngine.UnlockServiceViaSystemTaskAsync` — a transient 1-second one-shot `NT AUTHORITY\SYSTEM` scheduled task (locale-independent `/SC ONSTART` + immediate `/Run` + immediate `/Delete`) that cleanly unlocks any stopped/stuck hardened service, restores maintenance SDDL and directory ACLs, and removes the prior registration automatically.
  - Added resilient in-place `sc.exe config` fallback (plus clear guidance if `services.msc` holds a `1072` marked-for-delete handle) and guaranteed `ServiceName` initialization in `HardenedWindowsServiceLifetime`.

---

## [1.3.1] - 2026-12-28

### Fixed
- **Critical Fix — Single-File `SYSTEM` Agent Startup (`0x8000809F` Extraction Failure):**
  - Fixed a regression in `v1.3.0` where single-file `ADGateKeeper.Agent.exe` failed to launch under `NT AUTHORITY\SYSTEM` on machines where `C:\Windows\System32\config\systemprofile\AppData\Local\Temp` does not exist (`DOTNET_BUNDLE_EXTRACT_BASE_DIR` unset).
  - `WtsNative.LaunchProtectedSystemAgentInSession` now pre-creates `C:\ProgramData\ADGateKeeper\Agent\.runtime` (owned by `SYSTEM`) and injects `DOTNET_BUNDLE_EXTRACT_BASE_DIR`, `TEMP`, and `TMP` directly into the `CreateProcessAsUser` Unicode environment block so the single-file WPF Agent always starts cleanly on boot and user logon while keeping extracted native DLLs locked inside `SYSTEM`-only storage.
- **Fast Non-Blocking Boot Service Startup (`WatchdogWorker`):**
  - Yielded immediately at the start of `WatchdogWorker.ExecuteAsync` so Windows SCM receives `SERVICE_RUNNING` in `< 50ms` at boot, moved recursive `icacls` NTFS ACL re-assertion onto a non-blocking background thread, and removed synchronous stdout/stderr pipe redirection in `FileSystemLockGuard.RunHidden` to prevent any subprocess pipe deadlocks.
- **Watchdog Service File Logging:**
  - Added persistent daily diagnostic logs (`C:\ProgramData\ADGateKeeper\Agent\Logs\watchdog-YYYY-MM-DD.log`) recording service startup, file locks, and Agent session launch PIDs/errors.

---

## [1.3.0] - 2026-12-28

### Security & Anti-Tamper Filesystem Fortress
- **Single-File Self-Contained Agent & Watchdog Binaries (Zero Loose DLLs):**
  - Switched `ADGateKeeper.Agent.exe` and `ADGateKeeper.AgentService.exe` to single-file self-contained packaging (`PublishSingleFile=true`, `EnableCompressionInSingleFile=true`, `IncludeNativeLibrariesForSelfExtract=true`), eliminating all 300+ loose `.dll` files and localization folders from `C:\Program Files\ADGateKeeper\Agent` so unloaded dependencies can never be deleted to trigger `FileNotFoundException` crashes.
  - Upgrading from earlier versions automatically sweeps away legacy loose DLLs and language folders before installing the clean single-file executables.
- **Kernel-Level NTFS Anti-Delete & Anti-Rename Locks (`FileSystemLockGuard`):**
  - Both `ADGateKeeper.AgentService` and `ADGateKeeper.Agent` (`NT AUTHORITY\SYSTEM`) now hold mutual persistent `FileAccess.Read, FileShare.Read` handles (explicitly omitting `FileShare.Write` and `FileShare.Delete`) on every executable in `C:\Program Files\ADGateKeeper\Agent` plus a non-delete directory handle on the installation folder itself, and `ADGateKeeperAgentService` locks `C:\ProgramData\ADGateKeeper\Agent\agent-config.json`.
  - Attempting to delete, rename, move, or overwrite any binary, config file, or the installation directory fails at the Windows NTFS driver level (`ERROR_SHARING_VIOLATION`) — even from elevated Local Administrator shells — until cleanly unlocked via the authenticated Admin Named Pipe (`UNLOCK_AND_STOP`) during official Setup/Upgrade/Uninstall.
- **`SYSTEM`-Only NTFS Directory ACLs + Self-Healing Enforcement:**
  - Locked down `C:\Program Files\ADGateKeeper\Agent` and `C:\ProgramData\ADGateKeeper\Agent` with Owner = `NT AUTHORITY\SYSTEM` and protected DACLs (`SYSTEM = Full Control`, `Administrators & Users = Read & Execute ONLY`), continuously re-asserted every 15 seconds by the Watchdog Service.
- **Authenticated Admin-Pipe Config Writes (`WRITE_CONFIG`) & Global Exception Shield:**
  - `Configure / API Key (Admin)` and `--set-config` now send validated config updates over the authenticated local Admin Named Pipe so `SYSTEM` Watchdog atomically unlocks, writes, re-locks, and hot-reloads `agent-config.json` without weakening folder protections.
  - Added global WinForms + WPF + AppDomain unhandled exception shields in `ADGateKeeper.Agent` so modal `.NET Unhandled Exception` popups can never stall or freeze endpoint protection.

### UI / UX Improvements
- **Fully Expandable, Resizable & Full-Screen (Maximizable) Desktop Windows:**
  - Upgraded **Server Setup Installer**, **Agent Setup Installer**, **Server Tray Desktop Monitor (`ServerStatusWindow`)**, **Endpoint Agent Status Widget (`StatusWindow`)**, and **Admin Connection Configuration (`ConfigureConnectionWindow`)** to `ResizeMode="CanResize"` with responsive grids, scrollable forms, and fluid expanding log/status panes so every desktop window can be freely drag-resized or maximized to full screen.

### Changed
- Bumped all components, installers, documentation, and GitHub Pages site to **`1.3.0`** and expanded the xUnit suite to **20 automated tests** (including live NTFS kernel lock verification).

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
