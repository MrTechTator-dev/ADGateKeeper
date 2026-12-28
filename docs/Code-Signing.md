# Code Signing & Verified Publisher Guide (`MrTechTator-dev`)

All ADGateKeeper executables and installers ship with embedded Windows PE publisher metadata (`Company` = `MrTechTator-dev`, `Authors` = `MrTechTator-dev`, `Copyright` = `Copyright (c) 2026 MrTechTator-dev`, and Windows Apps & Features `Publisher` = `MrTechTator-dev`).

To make Windows UAC, SmartScreen, and endpoint security suites (such as Kaspersky Endpoint Security or Microsoft Defender) display **`Verified publisher: MrTechTator-dev`** with zero unsigned-binary warnings, digitally sign the release binaries with an Authenticode Code Signing Certificate.

---

## Option 1: Active Directory / Internal Enterprise Trust (Free)

For domain-joined Windows workstations, you can issue your own `MrTechTator-dev` certificate (either via your AD CS enterprise CA or our script below) and distribute the public `.cer` via Group Policy:

### 1. Create the Certificate & Sign Local Builds
```powershell
# Generate a 5-year SHA-256 certificate (stored in .\certs\, automatically git-ignored)
.\scripts\Sign-Release.ps1 -CreateSelfSignedCert -CertPassword "YourStrongCertPassword!"

# Build and Authenticode-sign ALL binaries (Server, ServerTray, Agent, AgentService, and both Setup EXEs)
.\build.ps1 -SignCertPath ".\certs\MrTechTator-dev.pfx" -SignCertPassword "YourStrongCertPassword!"
```

### 2. Trust `MrTechTator-dev` Across All Domain Workstations via GPO
1. Open **Group Policy Management (`gpmc.msc`)** and edit a GPO linked to your workstations/servers OU.
2. Navigate to **Computer Configuration → Policies → Windows Settings → Security Settings → Public Key Policies**.
3. Right-click **Trusted Root Certification Authorities** → **Import** → select `certs\MrTechTator-dev.cer`.
4. Right-click **Trusted Publishers** → **Import** → select `certs\MrTechTator-dev.cer`.
5. Run `gpupdate /force` on endpoints (or wait for normal GPO refresh).

Every ADGateKeeper binary will now show **`Verified publisher: MrTechTator-dev`** in Windows UAC and File Properties → Digital Signatures, and you can also allowlist the `MrTechTator-dev` certificate directly in Kaspersky Security Center → Application Control / Trusted Zone!

---

## Option 2: Automated Signing in GitHub Actions Releases

`.github/workflows/release.yml` automatically signs every tagged release (`v*`) if you add two repository secrets under **GitHub → Settings → Secrets and variables → Actions**:

1. `CODESIGN_PFX_BASE64` — Base64 encoding of your `.pfx` file:
   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes(".\certs\MrTechTator-dev.pfx")) | Set-Clipboard
   ```
2. `CODESIGN_PFX_PASSWORD` — Password protecting your `.pfx` file.

*(Never commit `.pfx` or `.p12` files to Git; they are excluded in `.gitignore`.)*

---

## Option 3: Public Internet Trust (Commercial CA)

If you distribute ADGateKeeper to third-party computers outside your own Active Directory domain, obtain a publicly trusted Code Signing certificate from **Microsoft Azure Trusted Signing**, **SSL.com**, **DigiCert**, or **Sectigo**, and pass that `.pfx` to `.\build.ps1 -SignCertPath ...` or `CODESIGN_PFX_BASE64`.
