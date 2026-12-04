$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$env:CGO_ENABLED = "1"
if (-not $env:CC) {
    $env:CC = "gcc"
}

Write-Host "Building MyPassword (Go + Viva)..." -ForegroundColor Cyan
go test ./...
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed."
}

go build -trimpath -ldflags="-s -w -H=windowsgui" -o mypassword.exe ./cmd/mypassword
if ($LASTEXITCODE -ne 0) {
    throw "Build failed."
}

$file = Get-Item mypassword.exe
Write-Host ("Built {0} ({1:N1} MB)" -f $file.FullName, ($file.Length / 1MB)) -ForegroundColor Green
