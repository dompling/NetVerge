param([Parameter(Mandatory)][ValidateSet('service','sidecar')][string]$Mode)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:NV_RUNNER_KIND -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'dompling/NetVerge' -or
    $env:GITHUB_REF -cne 'refs/heads/test/windows-lifecycle-recovery-89' -or $env:NETVERGE_MITM_ROUTE_DEV_CONFIG) {
    throw 'Use only the isolated Windows lifecycle runner without a route bootstrap'
}

$root = $env:NV_PACKAGE
$app = Join-Path $root 'NetVerge-MITM.exe'
$launcher = Join-Path $root 'NetVerge-MITM.ps1'
$homeDir = Join-Path $env:APPDATA 'io.github.dompling.netverge.mitm-test'
$serviceDir = Join-Path $env:ProgramData 'clash-verge-service-dev'
$serviceName = 'clash_verge_service_dev'
$localCore = Join-Path $root 'verge-mihomo.exe'
$installedCore = Join-Path $serviceDir 'cores/verge-mihomo.exe'
$guard = Join-Path $env:GITHUB_WORKSPACE 'engines/mihomo-route/service/assert-product-namespace-unused.ps1'
$serviceMode = $Mode -eq 'service'
$expected = if ($serviceMode) { $installedCore } else { $localCore }
$desktop = $null
$ownInstall = $false

function Get-Cores {
    Get-Process -Name 'verge-mihomo','verge-mihomo-alpha','netverge-mihomo-service' -ErrorAction SilentlyContinue
}

function Assert-Profile {
    if ((Get-FileHash -LiteralPath $fixture).Hash -cne $fixtureHash) { throw 'Existing profile bytes changed' }
    if ((Get-Content -LiteralPath $profiles) -notcontains 'current: Lrecovery') { throw 'Profile selection changed' }
    $saved = Get-Content -LiteralPath $settings
    foreach ($field in @('enable_tun_mode', 'enable_system_proxy', 'enable_dns_settings', 'auto_check_update')) {
        if ($saved -notcontains ($field + ': false')) { throw "Setting changed: $field" }
    }
    & $guard
}

function Assert-Isolation {
    Assert-Profile
    if (!$serviceMode) {
        if (Get-Service $serviceName -ErrorAction SilentlyContinue) { throw 'Unexpected service on Sidecar runner' }
    } else {
        $live = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($live.State -ne 'Running' -or $live.ProcessId -ne $servicePid) { throw 'Existing test service stopped or was replaced' }
        if ((Get-FileHash -LiteralPath $installedCore).Hash -cne $approvedHash) { throw 'Approved core changed' }
    }
}

function Wait-Core([string]$Phase, [int]$Previous = 0) {
    $end = [DateTime]::UtcNow.AddSeconds(75)
    $stable = 0
    $observed = 0
    do {
        Start-Sleep -Milliseconds 500
        $desktop.Refresh()
        if ($desktop.HasExited) { throw "$Phase desktop exited early" }
        $list = @(Get-Cores)
        $live = $list | Where-Object { $_.Path -ieq $expected -and $_.Id -ne $Previous }
        if ($list.Count -eq 1 -and $live -and $desktop.MainWindowHandle -ne [IntPtr]::Zero) {
            if ($observed -eq $live.Id) { $stable++ } else { $observed = $live.Id; $stable = 1 }
            if ($stable -ge 8) { return $live }
        } else { $stable = 0 }
    } while ([DateTime]::UtcNow -lt $end)
    $packagedCount = @($list | Where-Object { $_.Path -ieq $localCore }).Count
    $serviceCount = @($list | Where-Object { $_.Path -ieq $installedCore }).Count
    throw "$Phase did not settle: cores=$($list.Count), packaged=$packagedCount, service=$serviceCount, window=$($desktop.MainWindowHandle -ne [IntPtr]::Zero)"
}

function Stop-OwnedDesktop {
    if ($desktop -and !$desktop.HasExited) {
        if ($desktop.Path -ine $app) { throw 'Refusing to stop an unrelated process' }
        # Kill only the desktop, never its tree: Windows must release its Job Object itself.
        $desktop.Kill()
        if (!$desktop.WaitForExit(15000)) { throw 'Owned desktop failed to exit' }
    }
}

function Assert-NoCore {
    $end = [DateTime]::UtcNow.AddSeconds(30)
    do {
        if (@(Get-Cores).Count -eq 0) { return }
        Start-Sleep -Milliseconds 300
    } while ([DateTime]::UtcNow -lt $end)
    throw 'An orphaned core remained'
}

& $guard
if ((Test-Path -LiteralPath $homeDir) -or (Test-Path -LiteralPath $serviceDir) -or
    (Get-Service $serviceName -ErrorAction SilentlyContinue) -or
    (Get-Process -Name NetVerge-MITM -ErrorAction SilentlyContinue) -or @(Get-Cores).Count) {
    throw 'Testing requires a clean runner; existing state will not be removed'
}

$workspace = Join-Path $homeDir 'profiles/Lrecovery'
$null = New-Item -Path $workspace -ItemType Directory -Force
$fixture = Join-Path $workspace 'config.yaml'
$profiles = Join-Path $homeDir 'profiles.yaml'
$settings = Join-Path $homeDir 'verge.yaml'
@(
    'language: en'
    'clash_core: verge-mihomo'
    'enable_tun_mode: false'
    'enable_system_proxy: false'
    'enable_proxy_guard: false'
    'enable_silent_start: false'
    'enable_dns_settings: false'
    'auto_check_update: false'
) | Set-Content -LiteralPath $settings -Encoding utf8NoBOM
@('current: Lrecovery','items:','  - uid: Lrecovery','    type: local','    name: Lifecycle','    file: Lrecovery/config.yaml') |
    Set-Content -LiteralPath $profiles -Encoding utf8NoBOM
@('mode: rule','allow-lan: false','dns: {enable: false}','tun: {enable: false}') |
    Set-Content -LiteralPath (Join-Path $homeDir 'config.yaml') -Encoding utf8NoBOM
@('ipv6: false','proxies: []','rules:','  - MATCH,REJECT') | Set-Content -LiteralPath $fixture -Encoding utf8NoBOM
$fixtureHash = (Get-FileHash -LiteralPath $fixture).Hash
$env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $env:RUNNER_TEMP 'nv-lifecycle-webview'
try {
    if ($serviceMode) {
        $ownInstall = $true
        & $launcher -Action Install
        $existing = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        $servicePid = $existing.ProcessId
        $approvedHash = (Get-FileHash -LiteralPath $localCore).Hash
        if (!$servicePid -or $existing.State -ne 'Running') { throw 'Development service not ready' }
        Write-Host 'PASS: test service already running before desktop startup'
    }
    Assert-Isolation
    $desktop = Start-Process -FilePath $app -WorkingDirectory $root -PassThru
    $core = Wait-Core 'Initial startup'
    Assert-Isolation
    Write-Host "PASS: $Mode opened an existing local workspace with exactly one matching core"
    if ($serviceMode) {
        # The only service core allowed here was installed by this job from the pinned package.
        if ($core.Path -ine $installedCore -or $core.HasExited) { throw 'Refusing to stop a non-fixture core' }
        $core.Kill()
        if (!$core.WaitForExit(15000)) { throw 'Development core failed to exit' }
        $newCore = Wait-Core 'Watchdog recovery' $core.Id
        Assert-Isolation
        Write-Host 'PASS: same development service recovered a new core PID after abnormal exit, no competing Sidecar'
    } else {
        Stop-OwnedDesktop
        if (!$core.WaitForExit(15000)) { throw 'Sidecar survived a desktop crash' }
        Assert-NoCore
        Assert-Isolation
        $desktop = Start-Process -FilePath $app -WorkingDirectory $root -PassThru
        $newCore = Wait-Core 'Sidecar relaunch'
        Assert-Isolation
        Write-Host 'PASS: abrupt desktop exit reaped Sidecar; relaunch reopened the existing profile with one new Sidecar'
    }
    Write-Host 'PASS: selected profile bytes, disabled TUN, system proxy, DNS settings and update checks preserved'
} finally {
    try {
        Stop-OwnedDesktop
    } finally {
        if ($ownInstall) {
            & $launcher -Action Uninstall
            if ((Get-Service $serviceName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $installedCore)) {
                throw 'Development service uninstall left service or approved core behind'
            }
        }
        Assert-NoCore
        Assert-Profile
        Write-Host 'PASS: cleanup removed owned core processes and left the local profile unchanged'
    }
}
