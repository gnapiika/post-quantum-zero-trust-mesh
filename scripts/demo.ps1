[CmdletBinding()]
param([switch]$Short)

$ErrorActionPreference = 'Stop'
$results = [System.Collections.Generic.List[object]]::new()

function Invoke-ReviewStep([string]$Name, [scriptblock]$Run, [string]$Skip) {
    Write-Host ''
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    if ($Skip) {
        Write-Host "SKIPPED $Skip" -ForegroundColor Yellow
        $results.Add([pscustomobject]@{ Step = $Name; Result = 'SKIPPED' })
        return
    }
    try {
        $global:LASTEXITCODE = 0
        & $Run
        if ($LASTEXITCODE -ne 0) { throw "Exit code $LASTEXITCODE" }
        Write-Host 'PASS' -ForegroundColor Green
        $results.Add([pscustomobject]@{ Step = $Name; Result = 'PASS' })
    }
    catch {
        Write-Host "FAIL $($_.Exception.Message)" -ForegroundColor Red
        $results.Add([pscustomobject]@{ Step = $Name; Result = 'FAIL' })
    }
}

function Resolve-OptionalTool([string]$Override, [string]$Name, [string]$Portable) {
    if ($Override) { return $Override }
    $tool = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($tool) { return $tool.Source }
    if ($Portable -and (Test-Path -LiteralPath $Portable -PathType Leaf -ErrorAction SilentlyContinue)) {
        return (Resolve-Path -LiteralPath $Portable).Path
    }
}

Push-Location -LiteralPath (Join-Path $PSScriptRoot '..')
try {
    $python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
    $vaultSetting = $env:MEMBER2_VAULT_BIN
    $opaSetting = $env:MEMBER2_OPA_BIN
    $envoySetting = $env:ENVOY
    $vault = Resolve-OptionalTool $vaultSetting 'vault' '.lab-tools\vault.exe'
    $opa = Resolve-OptionalTool $opaSetting 'opa' '.lab-tools\opa.exe'
    $envoy = Resolve-OptionalTool $envoySetting 'envoy' $null
    $samples = if ($Short) { 10 } else { 100 }
    $warmups = if ($Short) { 2 } else { 10 }
    $rotations = if ($Short) { 2 } else { 10 }
    Write-Host 'Member 2 practical review | Post-Quantum Zero-Trust Mesh'
    Invoke-ReviewStep 'Environment and PQC support' {
        & $python --version
        if ($LASTEXITCODE) { throw 'Python unavailable' }
        @'
from crypto._openssl import libraries, run
print(libraries()[2])
groups = run("list", "-tls1_3", "-tls-groups").stdout.decode().strip().lower().split(":")
required = {"x25519", "mlkem768", "x25519mlkem768"}
if not required.issubset(groups) or b"ML-DSA-65" not in run("list", "-signature-algorithms").stdout:
    raise SystemExit("OpenSSL is missing a required TLS group or signature algorithm.")
print("Available: X25519, ML-KEM-768, X25519MLKEM768 and ML-DSA-65")
'@ | & $python -
    }
    Invoke-ReviewStep 'X25519, ML-KEM-768 and hybrid HKDF' {
        & $python crypto/hybrid/demo.py
    }
    Invoke-ReviewStep 'Classical CA and ML-DSA certificate issuance' {
        & $python tests/integration/test_member2.py -v PKITests.test_issued_certs_have_expected_signatures_and_roles
    }
    Invoke-ReviewStep 'Classical and hybrid mTLS, identities and fallback rejection' {
        & $python tests/integration/test_member2.py -v MutualTLSTests
    }
    Invoke-ReviewStep 'Certificate rotation, reload and existing-session revocation' {
        & $python tests/integration/test_rotation.py -v
    }
    $env:MEMBER2_VAULT_BIN = $vault
    $env:MEMBER2_OPA_BIN = $opa
    $env:ENVOY = $envoy
    Invoke-ReviewStep 'Live Vault CSR signing and revocation' {
        & $python tests/integration/test_vault.py -v
    } -Skip $(if (-not $vault) { 'Vault executable unavailable' })
    Invoke-ReviewStep 'Member 3 OPA policy' {
        & $python tests/integration/test_team_policy.py -v
    } -Skip $(if (-not $opa) { 'OPA executable unavailable' })
    Invoke-ReviewStep 'Live Envoy hybrid mTLS' {
        & $python tests/integration/test_envoy.py -v
    } -Skip $(if (-not $envoy) { 'Envoy executable unavailable' })
    Invoke-ReviewStep 'Automated test suite' {
        & $python -m unittest discover -v -s tests/integration
    }
    Invoke-ReviewStep 'Classical and hybrid TLS performance' {
        & $python benchmarks/handshake/run.py --samples $samples --warmups $warmups --summary
    }
    Invoke-ReviewStep 'Hybrid mTLS availability during rotation' {
        & $python benchmarks/handshake/rotation.py --rotations $rotations
    }
    Write-Host ''
    Write-Host '=== Final demonstration summary ===' -ForegroundColor Cyan
    $results | Format-Table -AutoSize
    $failed = @($results | Where-Object Result -EQ 'FAIL').Count
    $skipped = @($results | Where-Object Result -EQ 'SKIPPED').Count
    Write-Host "$($results.Count - $failed - $skipped) passed, $failed failed, $skipped skipped"
    exit [int]($failed -gt 0)
}
finally {
    $env:MEMBER2_VAULT_BIN = $vaultSetting
    $env:MEMBER2_OPA_BIN = $opaSetting
    $env:ENVOY = $envoySetting
    Pop-Location
}
