<#
.SYNOPSIS
    Builds, tests, publishes, and packages ADGateKeeper Server, Agent, Watchdog Service,
    and standalone Windows GUI/Silent Setup Installers into .\dist\
.PARAMETER FrameworkDependent
    If specified, builds smaller installers that require .NET 10 Runtime installed on target machines.
    By default, builds fully self-contained win-x64 installers with zero prerequisites!
.PARAMETER SkipTests
    Skips running xUnit automated tests.
#>
param(
    [switch]$FrameworkDependent,
    [switch]$SkipTests,
    [string]$SignCertPath = "",
    [string]$SignCertPassword = "",
    [string]$SignThumbprint = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist"
$ServerOut = Join-Path $Dist "Server"
$AgentOut = Join-Path $Dist "Agent"
$ServerPayloadDir = Join-Path $Root "src\ADGateKeeper.Server.Installer\Payload"
$AgentPayloadDir = Join-Path $Root "src\ADGateKeeper.Agent.Installer\Payload"
$SelfContainedFlag = if ($FrameworkDependent) { "false" } else { "true" }
$SignScript = Join-Path $Root "scripts\Sign-Release.ps1"
$ShouldSign = (-not [string]::IsNullOrWhiteSpace($SignCertPath)) -or (-not [string]::IsNullOrWhiteSpace($SignThumbprint))

function Invoke-CodeSignIfConfigured([string[]]$Files) {
    if (-not $ShouldSign) { return }
    & $SignScript -CertPath $SignCertPath -CertPassword $SignCertPassword -CertThumbprint $SignThumbprint -TargetFiles $Files
    if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed!" }
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ADGateKeeper Full Build & Installer Packaging Pipeline  " -ForegroundColor Cyan
Write-Host "  SelfContained = $SelfContainedFlag | RID = win-x64      " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# Clean previous outputs
if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
New-Item -ItemType Directory -Path $ServerOut -Force | Out-Null
New-Item -ItemType Directory -Path $AgentOut -Force | Out-Null
New-Item -ItemType Directory -Path $ServerPayloadDir -Force | Out-Null
New-Item -ItemType Directory -Path $AgentPayloadDir -Force | Out-Null

# Step 1: Run automated tests
if (-not $SkipTests) {
    Write-Host "`n[1/5] Running automated xUnit test suite..." -ForegroundColor Yellow
    dotnet test (Join-Path $Root "tests\ADGateKeeper.Tests\ADGateKeeper.Tests.csproj") -c Release
    if ($LASTEXITCODE -ne 0) { throw "Automated tests failed!" }
}

# Step 2: Publish Central Server + Server Tray Monitor
Write-Host "`n[2/5] Publishing ADGateKeeper Central Server & Server Tray Monitor..." -ForegroundColor Yellow
dotnet publish (Join-Path $Root "src\ADGateKeeper.Server\ADGateKeeper.Server.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=false -p:DebugType=None -p:DebugSymbols=false `
    -o $ServerOut
if ($LASTEXITCODE -ne 0) { throw "Server publish failed!" }

dotnet publish (Join-Path $Root "src\ADGateKeeper.ServerTray\ADGateKeeper.ServerTray.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=false -p:DebugType=None -p:DebugSymbols=false `
    -o $ServerOut
if ($LASTEXITCODE -ne 0) { throw "ServerTray publish failed!" }

Invoke-CodeSignIfConfigured @(
    (Join-Path $ServerOut "ADGateKeeper.Server.exe"),
    (Join-Path $ServerOut "ADGateKeeper.ServerTray.exe")
)

$ServerZip = Join-Path $ServerPayloadDir "server-payload.zip"
if (Test-Path $ServerZip) { Remove-Item $ServerZip -Force }
Write-Host "Compressing Server + Tray Monitor payload -> $ServerZip"
Compress-Archive -Path (Join-Path $ServerOut "*") -DestinationPath $ServerZip -CompressionLevel Optimal

# Step 3: Publish Endpoint Agent + Watchdog Service as single-file self-contained EXEs (zero loose DLLs to tamper with)
Write-Host "`n[3/5] Publishing ADGateKeeper Endpoint Agent & Watchdog Service (Single-File Hardened)..." -ForegroundColor Yellow
dotnet publish (Join-Path $Root "src\ADGateKeeper.Agent\ADGateKeeper.Agent.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=None -p:DebugSymbols=false `
    -o $AgentOut
if ($LASTEXITCODE -ne 0) { throw "Agent publish failed!" }

dotnet publish (Join-Path $Root "src\ADGateKeeper.AgentService\ADGateKeeper.AgentService.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=None -p:DebugSymbols=false `
    -o $AgentOut
if ($LASTEXITCODE -ne 0) { throw "AgentService publish failed!" }

# Keep Agent payload directory strictly to the two self-contained executables
Get-ChildItem $AgentOut -Force | Where-Object { $_.Name -notin @("ADGateKeeper.Agent.exe", "ADGateKeeper.AgentService.exe") } | Remove-Item -Recurse -Force

Invoke-CodeSignIfConfigured @(
    (Join-Path $AgentOut "ADGateKeeper.Agent.exe"),
    (Join-Path $AgentOut "ADGateKeeper.AgentService.exe")
)

$AgentZip = Join-Path $AgentPayloadDir "agent-payload.zip"
if (Test-Path $AgentZip) { Remove-Item $AgentZip -Force }
Write-Host "Compressing single-file Agent + Service payload -> $AgentZip"
Compress-Archive -Path (Join-Path $AgentOut "*") -DestinationPath $AgentZip -CompressionLevel Fastest

# Step 4: Build Standalone Server Setup Installer (.exe)
Write-Host "`n[4/5] Building ADGateKeeper-Server-Setup.exe..." -ForegroundColor Yellow
$ServerSetupTemp = Join-Path $Dist "_server_setup"
dotnet publish (Join-Path $Root "src\ADGateKeeper.Server.Installer\ADGateKeeper.Server.Installer.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false `
    -o $ServerSetupTemp
if ($LASTEXITCODE -ne 0) { throw "Server Installer build failed!" }
Copy-Item (Join-Path $ServerSetupTemp "ADGateKeeper-Server-Setup.exe") (Join-Path $Dist "ADGateKeeper-Server-Setup.exe") -Force
Remove-Item $ServerSetupTemp -Recurse -Force

# Step 5: Build Standalone Agent Setup Installer (.exe)
Write-Host "`n[5/5] Building ADGateKeeper-Agent-Setup.exe..." -ForegroundColor Yellow
$AgentSetupTemp = Join-Path $Dist "_agent_setup"
dotnet publish (Join-Path $Root "src\ADGateKeeper.Agent.Installer\ADGateKeeper.Agent.Installer.csproj") `
    -c Release -r win-x64 --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false `
    -o $AgentSetupTemp
if ($LASTEXITCODE -ne 0) { throw "Agent Installer build failed!" }
Copy-Item (Join-Path $AgentSetupTemp "ADGateKeeper-Agent-Setup.exe") (Join-Path $Dist "ADGateKeeper-Agent-Setup.exe") -Force
Remove-Item $AgentSetupTemp -Recurse -Force

Invoke-CodeSignIfConfigured @(
    (Join-Path $Dist "ADGateKeeper-Server-Setup.exe"),
    (Join-Path $Dist "ADGateKeeper-Agent-Setup.exe")
)

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  BUILD & PACKAGING SUCCEEDED!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Get-ChildItem $Dist -File | Format-Table Name, @{Label="Size (MB)"; Expression={[math]::Round($_.Length / 1MB, 2)}}, LastWriteTime -AutoSize
