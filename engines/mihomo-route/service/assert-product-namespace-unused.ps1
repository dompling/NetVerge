# Read-only guard for the disposable Windows acceptance runner. Never clean product state.
$ErrorActionPreference = 'Stop'
$paths = @(
    'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\clash_verge_service'
    (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'clash-verge-service')
    (Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'io.github.clash-verge-rev.clash-verge-rev')
)
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) { throw "Expected an untouched product namespace on the clean test runner: $path" }
}
Write-Host 'PASS: production service registration, service data and user profile remain absent'
