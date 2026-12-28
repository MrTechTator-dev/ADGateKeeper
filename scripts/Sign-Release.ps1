<#
.SYNOPSIS
    Authenticode code-signing helper for ADGateKeeper (Publisher: MrTechTator-dev).
    Can generate an internal/enterprise Code Signing certificate (CN=MrTechTator-dev)
    or sign built executables using an existing .pfx certificate or Windows cert store thumbprint.
.EXAMPLE
    # 1. Create a 5-year MrTechTator-dev code-signing cert (outputs .\certs\MrTechTator-dev.pfx + .cer) and sign .\dist\
    .\scripts\Sign-Release.ps1 -CreateSelfSignedCert -CertPassword "ChangeMe#2026!"

    # 2. Sign specific executables with an existing PFX (internal AD CA or commercial CA)
    .\scripts\Sign-Release.ps1 -CertPath ".\certs\MrTechTator-dev.pfx" -CertPassword "ChangeMe#2026!"
#>
param(
    [switch]$CreateSelfSignedCert,
    [string]$Subject = "CN=MrTechTator-dev, O=MrTechTator-dev",
    [string]$CertPath = "",
    [string]$CertPassword = "",
    [string]$CertThumbprint = "",
    [string]$TimestampServer = "http://timestamp.digicert.com",
    [string[]]$TargetFiles = @()
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$CertDir = Join-Path $Root "certs"

if ($CreateSelfSignedCert) {
    if ([string]::IsNullOrWhiteSpace($CertPassword)) {
        throw "Provide -CertPassword when creating a new code-signing PFX certificate."
    }
    New-Item -ItemType Directory -Path $CertDir -Force | Out-Null
    $pfxOut = if ([string]::IsNullOrWhiteSpace($CertPath)) { Join-Path $CertDir "MrTechTator-dev.pfx" } else { $CertPath }
    $cerOut = [System.IO.Path]::ChangeExtension($pfxOut, ".cer")

    Write-Host "Creating 5-year SHA-256 Authenticode certificate for '$Subject'..." -ForegroundColor Cyan
    $newCert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(5) `
        -CertStoreLocation "Cert:\CurrentUser\My"

    $securePwd = ConvertTo-SecureString -String $CertPassword -Force -AsPlainText
    Export-PfxCertificate -Cert $newCert -FilePath $pfxOut -Password $securePwd | Out-Null
    Export-Certificate -Cert $newCert -FilePath $cerOut | Out-Null

    Write-Host "Exported private PFX (keep secret, git-ignored): $pfxOut" -ForegroundColor Green
    Write-Host "Exported public CER (deploy via AD GPO Trusted Root + Trusted Publishers): $cerOut" -ForegroundColor Green
    $CertPath = $pfxOut
}

$cert = $null
if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    $cert = Get-ChildItem "Cert:\CurrentUser\My\$CertThumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { $cert = Get-ChildItem "Cert:\LocalMachine\My\$CertThumbprint" -ErrorAction SilentlyContinue }
    if (-not $cert) { throw "Certificate thumbprint '$CertThumbprint' not found in CurrentUser\My or LocalMachine\My." }
}
elseif (-not [string]::IsNullOrWhiteSpace($CertPath)) {
    if (-not (Test-Path $CertPath)) { throw "Certificate file not found: $CertPath" }
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath, $CertPassword, $flags)
}
else {
    throw "Specify -CertPath, -CertThumbprint, or -CreateSelfSignedCert."
}

if ($TargetFiles.Count -eq 0) {
    $dist = Join-Path $Root "dist"
    $TargetFiles = @(
        (Join-Path $dist "Server\ADGateKeeper.Server.exe"),
        (Join-Path $dist "Server\ADGateKeeper.ServerTray.exe"),
        (Join-Path $dist "Agent\ADGateKeeper.Agent.exe"),
        (Join-Path $dist "Agent\ADGateKeeper.AgentService.exe"),
        (Join-Path $dist "ADGateKeeper-Server-Setup.exe"),
        (Join-Path $dist "ADGateKeeper-Agent-Setup.exe")
    ) | Where-Object { Test-Path $_ }
}

if ($TargetFiles.Count -eq 0) {
    Write-Warning "No target executables found to sign. Build first with .\build.ps1."
    exit 0
}

foreach ($file in $TargetFiles) {
    if (-not (Test-Path $file)) { continue }
    Write-Host "Signing $(Split-Path -Leaf $file) as '$($cert.Subject)'..." -ForegroundColor Yellow
    $sig = $null
    if (-not [string]::IsNullOrWhiteSpace($TimestampServer)) {
        try {
            $sig = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer -ErrorAction Stop
        } catch {
            Write-Warning "Timestamp server unreachable ($($_.Exception.Message)); signing without external timestamp."
            $sig = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -ErrorAction Stop
        }
    } else {
        $sig = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -ErrorAction Stop
    }

    if ($sig.Status -notin @("Valid", "UnknownError")) {
        throw "Authenticode signing failed for $file (Status=$($sig.Status): $($sig.StatusMessage))"
    }
    Write-Host "  -> Signed ($($sig.Status)) | Signer: $($sig.SignerCertificate.Subject)" -ForegroundColor Green
}
