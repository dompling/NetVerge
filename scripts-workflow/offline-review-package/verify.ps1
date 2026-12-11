$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Use a clean hosted runner only' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$scope = [System.Windows.Automation.TreeScope]::Descendants
$always = [System.Windows.Automation.Condition]::TrueCondition
$invokePattern = [System.Windows.Automation.InvokePattern]::Pattern
$valuePattern = [System.Windows.Automation.ValuePattern]::Pattern
$expandPattern = [System.Windows.Automation.ExpandCollapsePattern]::Pattern
function Wait-Match([scriptblock]$Find, [string]$Label) {
  $deadline = [DateTime]::UtcNow.AddSeconds(20)
  do {
    $value = & $Find
    if ($value) { return $value }
    Start-Sleep -Milliseconds 300
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "Timed out waiting for: $Label"
}
function Window-Of($App) {
  $App.Refresh()
  if ($App.HasExited) { throw "Fixture exited unexpectedly: $($App.ExitCode)" }
  if ($App.MainWindowHandle -ne [IntPtr]::Zero) {
    [System.Windows.Automation.AutomationElement]::FromHandle($App.MainWindowHandle)
  }
}
function Find-Name($Root, [string]$Name, $Pattern = $null) {
  $condition = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::NameProperty, $Name,
    [System.Windows.Automation.PropertyConditionFlags]::IgnoreCase
  )
  foreach ($candidate in $Root.FindAll($scope, $condition)) {
    if ($null -eq $Pattern) { return $candidate }
    $provider = $null
    if ($candidate.Current.IsEnabled -and $candidate.TryGetCurrentPattern($Pattern, [ref]$provider)) {
      return $provider
    }
  }
}
function Click-Name($Root, [string]$Name) {
  $action = Wait-Match { Find-Name $Root $Name $invokePattern } $Name
  $action.Invoke()
}
function Check-History($Root) {
  $summary = Wait-Match {
    foreach ($row in $Root.FindAll($scope, $always)) {
      if ($row.Current.Name -notmatch '^3\.2\.1\b') { continue }
      $provider = $null
      if ($row.TryGetCurrentPattern($expandPattern, [ref]$provider)) {
        if ($provider.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Collapsed) {
          $provider.Expand()
        }
        return $true
      }
      if ($row.TryGetCurrentPattern($invokePattern, [ref]$provider)) {
        $provider.Invoke()
        return $true
      }
    }
  } 'actionable saved review 3.2.1'
  if (!$summary) { throw 'No review summary' }
  $null = Wait-Match {
    foreach ($row in $Root.FindAll($scope, $always)) {
      if ($row.Current.Name -match 'Added: 0.+Changed: 1.+Removed: 0' -and !$row.Current.IsOffscreen) {
        return $true
      }
    }
  } 'expanded saved change counts'
}

$exe = Join-Path $env:RUNNER_TEMP 'netverge-offline-review-install/netverge-review-fixture.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Installed fixture executable missing' }
$installDir = Split-Path -Parent $exe
$app = $null
try {
  $app = Start-Process -FilePath $exe -WorkingDirectory $installDir -PassThru
  $window = Wait-Match { Window-Of $app } 'separate installed test window'
  $null = Wait-Match { Find-Name $window 'Offline review interface ready' } 'rendered fixture heading (not the window title)'
  Click-Name $window 'Preview subscription'
  $null = Wait-Match { Find-Name $window 'No saved reviews for this profile.' } 'empty history'
  $inputProvider = Wait-Match { Find-Name $window 'HTTPS manifest URL' $valuePattern } 'manifest text input'
  $inputProvider.SetValue('https://fixture.invalid/native-review')
  Click-Name $window 'Fetch preview'
  Click-Name $window 'Save review record'
  Check-History $window
  Click-Name $window 'Close preview'
  $firstPid = $app.Id
  if (!$app.CloseMainWindow() -or !$app.WaitForExit(20000) -or $app.ExitCode -ne 0) {
    throw 'Could not close the first app normally'
  }
  Write-Host 'Verified synthetic preview and saved review; the first installed app exited normally.'

  $app = Start-Process -FilePath $exe -WorkingDirectory $installDir -PassThru
  if ($app.Id -eq $firstPid) { throw 'Expected a fresh process' }
  $window = Wait-Match { Window-Of $app } 'reopened test window'
  Click-Name $window 'Preview subscription'
  Check-History $window
  if (Find-Name $window 'Save review record') { throw 'A preview had already run after restarting' }
  Write-Host 'PASS: installed NetVerge UI fixture preview, save, and read persisted review after clean process restart.'
} catch {
  if ($null -ne $app -and !$app.HasExited) {
    try {
      $root = Window-Of $app
      if ($root) {
        $known = @('Offline review interface ready', 'Preview subscription', 'Module subscription preview', 'HTTPS manifest URL', 'Fetch preview', 'Save review record', 'Saved review records', 'No saved reviews for this profile.')
        $observed = @($root.FindAll($scope, $always) | ForEach-Object { $_.Current.Name } | Where-Object { $known -contains $_ } | Select-Object -Unique)
        Write-Host "Known fixture controls: $($observed -join ', ')"
      }
    } catch { Write-Host 'Fixture control diagnostics unavailable' }
  }
  throw
} finally {
  if ($null -ne $app -and !$app.HasExited) {
    if (!$app.CloseMainWindow() -or !$app.WaitForExit(10000)) { Stop-Process -Id $app.Id -Force }
  }
}
