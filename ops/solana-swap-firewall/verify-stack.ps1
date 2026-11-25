<#
.SYNOPSIS
End-to-end live local stack smoke test for arkhe-solana-swap-gateway.
Validates policy, boots gateway on loopback with temp SQLite WAL, probes 401 fail-closed
and authenticated /health, /policy, /public-keys, /metrics, and /openapi.json, then shuts down cleanly.
#>
param(
  [int]$Port = 18091,
  [string]$PolicyPath = "orchestration/arkhe-runtime/config/solana-swap-policy.example.json"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Bin = "target/debug/arkhe-solana-swap-gateway.exe"
if (-not (Test-Path $Bin)) {
  throw "Binary $Bin not found. Build with: cargo build -p arkhe-runtime --features sqlite-activation --bin arkhe-solana-swap-gateway --locked"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("arkhe-firewall-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
$dbPath = Join-Path $tmpDir "state.sqlite"
$keysDir = Join-Path $tmpDir "keys"
$token = "smoke-test-token-" + [guid]::NewGuid().ToString("N")

try {
  Write-Host "[1/4] Validating policy..."
  & $Bin validate-policy --policy $PolicyPath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "validate-policy failed" }

  Write-Host "[2/4] Starting gateway on 127.0.0.1:$Port..."
  $env:ARKHE_SOLANA_SWAP_TOKEN = $token
  $proc = Start-Process -FilePath $Bin -ArgumentList @(
    "serve",
    "--bind", "127.0.0.1:$Port",
    "--db", $dbPath,
    "--keys-dir", $keysDir,
    "--policy", $PolicyPath,
    "--reconcile-interval-secs", "0"
  ) -PassThru -WindowStyle Hidden

  $baseUrl = "http://127.0.0.1:$Port"
  $headers = @{ Authorization = "Bearer $token" }

  # Wait for ready
  $ready = $false
  for ($i = 0; $i -lt 30; $i++) {
    try {
      $h = Invoke-RestMethod -Uri "$baseUrl/v1/solana/swap/health" -Headers $headers -TimeoutSec 2
      if ($h.status -eq "ok") { $ready = $true; break }
    } catch {
      Start-Sleep -Milliseconds 200
    }
  }
  if (-not $ready) { throw "Gateway did not become ready on $baseUrl" }

  Write-Host "[3/4] Probing unauthenticated 401 fail-closed..."
  $got401 = $false
  try {
    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/v1/solana/swap/health" -TimeoutSec 3 | Out-Null
  } catch {
    if ($_.Exception.Response.StatusCode.value__ -eq 401) { $got401 = $true }
  }
  if (-not $got401) { throw "Expected 401 Unauthorized without Bearer token" }

  Write-Host "[4/4] Probing authenticated /health, /policy, /public-keys, /metrics, /openapi.json..."
  $health = Invoke-RestMethod -Uri "$baseUrl/v1/solana/swap/health" -Headers $headers -TimeoutSec 5
  $policy = Invoke-RestMethod -Uri "$baseUrl/v1/solana/swap/policy" -Headers $headers -TimeoutSec 5
  $pubkeys = Invoke-RestMethod -Uri "$baseUrl/v1/solana/swap/public-keys" -Headers $headers -TimeoutSec 5
  $openapi = Invoke-RestMethod -Uri "$baseUrl/v1/solana/swap/openapi.json" -Headers $headers -TimeoutSec 5
  $metrics = (Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/v1/solana/swap/metrics" -Headers $headers -TimeoutSec 5).Content

  if ($health.realSignaturesProduced -ne 0 -or $health.broadcastCalls -ne 0) {
    throw "Safety invariant violated in health output"
  }
  if ($openapi.openapi -ne "3.1.0") { throw "Unexpected OpenAPI version" }
  if (-not $metrics.Contains("arkhe_solana_swap_real_signatures_produced_total 0")) {
    throw "Missing safety metric in /metrics"
  }

  $pathCount = ($openapi.paths.PSObject.Properties | Measure-Object).Count
  Write-Host "STACK_SMOKE_OK: policyDigest=$($policy.policyDigest) receiptKey=$($pubkeys.receiptKeyId) paths=$pathCount realSigs=$($health.realSignaturesProduced) broadcasts=$($health.broadcastCalls)"
} finally {
  if ($proc -and -not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
  }
  Remove-Item Env:ARKHE_SOLANA_SWAP_TOKEN -ErrorAction SilentlyContinue
  Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
