# Active Directory GPO & Enterprise Deployment Guide

## 1. Deploy the Central Server
1. Copy `dist\ADGateKeeper-Server-Setup.exe` to a Windows Server (e.g., an application server or member server in your AD domain).
2. Run `ADGateKeeper-Server-Setup.exe` as Administrator (or run silently):
   ```powershell
   .\ADGateKeeper-Server-Setup.exe /silent /port=5443 /admin-user=admin /admin-pass="StrongPass#2026!" /api-key="adgk_your_key_here" /max-sessions=1 /mode=Enforce
   ```
3. Verify the Web Command Center is reachable at `http://<server-fqdn>:5443`.
4. Copy the generated **Agent API Key** from the installer completion page (or generate dedicated keys in **Keys & Security**).

## 2. Pilot Testing (Recommended)
Before enabling strict enforcement across the entire domain:
- Set **Enforcement Mode** to **Warn Only** in the Web Dashboard (`Policies & Rules`).
- Deploy the Agent to a pilot OU of 5–10 workstations.
- Review the **Audit Log** and **Active Sessions** views to confirm normal users, RDS/Terminal Servers, and IT Admin accounts behave as expected.
- Add **Machine** exemptions (e.g., `RDS-*`, `JUMP-*`) or **AD Group** overrides (e.g., `Domain Admins`, `IT-Support`).
- Switch **Enforcement Mode** to **Enforce**.

## 3. Domain-Wide Rollout via Group Policy (GPO)
1. Place `ADGateKeeper-Agent-Setup.exe` on a read-only domain share (e.g., `\\corp.local\NETLOGON\ADGateKeeper\ADGateKeeper-Agent-Setup.exe` or `\\fileserver\Deploy$\ADGateKeeper\`).
2. Open **Group Policy Management Console (`gpmc.msc`)**.
3. Create a GPO linked to your Workstations OU (e.g., `Deploy - ADGateKeeper Endpoint Agent`).
4. Navigate to:
   **Computer Configuration -> Policies -> Windows Settings -> Scripts (Startup/Shutdown) -> Startup -> PowerShell Scripts**.
5. Add `scripts\Deploy-Agent-GPO.ps1` with parameters:
   ```
   -InstallerSharePath "\\corp.local\NETLOGON\ADGateKeeper\ADGateKeeper-Agent-Setup.exe" -ServerUrl "http://adgatekeeper.corp.local:5443" -ApiKey "adgk_..." -FailMode "FailOpen"
   ```
6. Alternatively, deploy via **Microsoft Intune** or **SCCM / ConfigMgr** using the built-in silent switches:
   - **Install command:**
     ```
     ADGateKeeper-Agent-Setup.exe /silent /server-url="http://adgatekeeper.corp.local:5443" /api-key="adgk_..." /fail-mode=FailOpen /watchdog=true
     ```
   - **Uninstall command:**
     ```
     "C:\Program Files\ADGateKeeper\Agent\Uninstall.exe" /uninstall /silent /wipe-config
     ```
   - **Detection rule:** Registry key `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ADGateKeeperAgent`, Value `DisplayVersion` equals `1.0.0`.

## 4. Network Ports
- Endpoints only need outbound TCP access to the Central Server port (default **TCP 5443**).
- No SMB file shares, no writable UNC folders, and no inbound ports on client workstations are required.
