<#
.SYNOPSIS
    Active Directory GPO Computer Startup deployment helper for ADGateKeeper Endpoint Agent.
.DESCRIPTION
    Assign this script via Group Policy:
    Computer Configuration -> Policies -> Windows Settings -> Scripts (Startup/Shutdown) -> Startup
    It checks whether ADGateKeeper Agent is already installed at the target version and runs
    a silent unattended install from your domain SYSVOL or software share.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerSharePath,

    [Parameter(Mandatory = $true)]
    [string]$ServerUrl,

    [Parameter(Mandatory = $true)]
    [string]$ApiKey,

    [ValidateSet("FailOpen", "FailClosed")]
    [string]$FailMode = "FailOpen",

    [string]$TargetVersion = "1.0.0"
)

$ErrorActionPreference = "Stop"
$RegPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ADGateKeeperAgent"

if (Test-Path $RegPath) {
    $installedVer = (Get-ItemProperty $RegPath -ErrorAction SilentlyContinue).DisplayVersion
    if ($installedVer -eq $TargetVersion) {
        exit 0
    }
}

if (-not (Test-Path $InstallerSharePath)) {
    Write-Error "Installer not reachable at $InstallerSharePath"
    exit 2
}

$LocalTemp = Join-Path $env:TEMP "ADGateKeeper-Agent-Setup.exe"
Copy-Item -Path $InstallerSharePath -Destination $LocalTemp -Force

$ArgsList = @(
    "/silent",
    "/server-url=`"$ServerUrl`"",
    "/api-key=`"$ApiKey`"",
    "/fail-mode=$FailMode",
    "/watchdog=true",
    "/startup=true",
    "/no-start"
)

$Proc = Start-Process -FilePath $LocalTemp -ArgumentList $ArgsList -Wait -PassThru -NoNewWindow
Remove-Item $LocalTemp -Force -ErrorAction SilentlyContinue
exit $Proc.ExitCode
