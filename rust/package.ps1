param(
  [string]$Formats = "nsis,wix"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command cargo-packager -ErrorAction SilentlyContinue)) {
  Write-Host "Installing cargo-packager ..." -ForegroundColor Cyan
  cargo install cargo-packager --locked
  if ($LASTEXITCODE -ne 0) { throw "cargo-packager installation failed." }
}

Write-Host "Running tests ..." -ForegroundColor Cyan
cargo test
if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

New-Item -ItemType Directory -Force dist | Out-Null
Write-Host "Packaging formats: $Formats" -ForegroundColor Cyan
cargo packager --release -p mypassword --formats $Formats --out-dir dist
if ($LASTEXITCODE -ne 0) { throw "Packaging failed." }

Copy-Item ..\LICENSE dist\LICENSE -Force
if (Test-Path THIRD-PARTY-LICENSES.md) {
  Copy-Item THIRD-PARTY-LICENSES.md dist\ -Force
}
Write-Host "Packages:" -ForegroundColor Green
Get-ChildItem dist | Select-Object Name, Length
