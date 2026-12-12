$ErrorActionPreference = 'Stop'
$results = Join-Path $env:RUNNER_TEMP 'netverge-build.jsonl'
$exe = @(Get-Content -LiteralPath $results | ForEach-Object {
  if ($_.Contains('"executable"')) {
    $item = ConvertFrom-Json -InputObject $_
    if ($item.target.name -eq 'app_lib' -and $item.profile.test -and $item.executable) { $item.executable }
  }
})
if ($exe.Count -ne 1 -or !(Test-Path -LiteralPath $exe[0] -PathType Leaf)) { throw 'Expected one app_lib test executable' }
$binary = $exe[0]
$acl = 'core::owner_identity::windows_owner::ca_storage'
$guards = @(
  "$($acl)::tests::private_storage_accepts_inheritance_and_rejects_foreign_access_without_repairing"
  "$($acl)::policy::tests::key_and_directory_reject_every_foreign_allow"
  "$($acl)::policy::tests::parent_may_be_readable_but_not_replaceable_by_another_principal"
  "$($acl)::policy::tests::directory_needs_private_inheritance_for_both_children_and_grandchildren"
  'config::workspace::publication_tests::cannot_switch_when_previous_profile_cannot_be_cleared'
  'config::workspace::publication_tests::failed_destination_keeps_previous_profile_inactive'
  'core::mitm::module_manager::publication::tests::failed_publication_restores_original_or_absent_store'
)
function Confirm-Guards {
  $lines = & $binary --exact --test-threads=1 --color never --format pretty @guards
  $lines | Write-Host
  if ($LASTEXITCODE -ne 0) { throw 'Guard suite failed' }
  foreach ($name in $guards) {
    if ($lines -cnotcontains "test $name ... ok") { throw "Missing passing guard $name" }
  }
}
Confirm-Guards

# Restrict only a unique empty runner fixture. No real service, trust store, keys or profiles.
$fixture = Join-Path $env:RUNNER_TEMP ("nv-soak-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture -ErrorAction Stop | Out-Null
$oldTmp = $env:TMP
$oldTemp = $env:TEMP
$process = $null
$out = Join-Path $env:RUNNER_TEMP 'nv-soak.log'
$err = Join-Path $env:RUNNER_TEMP 'nv-soak.err'
try {
  $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $descriptor = Get-Acl -LiteralPath $fixture
  $descriptor.SetAccessRuleProtection($true, $false)
  $descriptor.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
  ))
  Set-Acl -LiteralPath $fixture -AclObject $descriptor
  $env:TEMP = $fixture
  $env:TMP = $fixture
  $name = 'core::mitm::module_manager::tests::workspace_storage_soak'
  $process = Start-Process -FilePath $binary -ArgumentList @('--exact',$name,'--test-threads=1','--nocapture','--color','never','--format','pretty') -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
  $watch = [Diagnostics.Stopwatch]::StartNew()
  $samples = @()
  while (!$process.WaitForExit(15000)) {
    $process.Refresh()
    if ($watch.Elapsed.TotalMinutes -gt 13) { throw 'Soak exceeded its time budget' }
    if (!$process.HasExited) {
      $sample = [pscustomobject]@{
        seconds = [int]$watch.Elapsed.TotalSeconds
        handles = $process.HandleCount
        privateMiB = [math]::Round($process.PrivateMemorySize64 / 1MB, 1)
      }
      Write-Host "health sample: $sample"
      $samples += $sample
    }
  }
  $process.WaitForExit()
  $lines = Get-Content -LiteralPath $out
  $lines | Write-Host
  Get-Content -LiteralPath $err | Write-Host
  if ($process.ExitCode -ne 0 -or !($lines -match 'PASS: elapsed_s=') -or !($lines -match '^test result: ok\. 1 passed; 0 failed;')) { throw 'Soak failed or did not run' }
  if ($samples.Count -lt 30) { throw 'Insufficient health samples' }
  $peakHandles = ($samples | Measure-Object handles -Maximum).Maximum
  $peakPrivate = ($samples | Measure-Object privateMiB -Maximum).Maximum
  if ($peakHandles -gt $samples[0].handles + 64 -or $peakPrivate -gt $samples[0].privateMiB + 128) { throw 'Exceeded handle or private-memory growth budget' }
  if (Get-ChildItem -Force -LiteralPath $fixture) { throw 'Soak left temporary files behind' }
  Write-Host "PASS: $($samples.Count) samples; handles first/peak $($samples[0].handles)/$peakHandles; private MiB first/peak $($samples[0].privateMiB)/$peakPrivate"
} finally {
  if ($process -and !$process.HasExited) {
    $process.Kill()
    $process.WaitForExit()
  }
  $env:TMP = $oldTmp
  $env:TEMP = $oldTemp
  Remove-Item -LiteralPath $fixture -Recurse -Force
}
Confirm-Guards
Write-Host 'PASS: seven ACL, rejected transition and rollback guard tests passed before and after soak'
