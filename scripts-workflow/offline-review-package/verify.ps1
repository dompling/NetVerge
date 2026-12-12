$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Use a clean hosted runner only' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$scope = [System.Windows.Automation.TreeScope]::Descendants
$always = [System.Windows.Automation.Condition]::TrueCondition
$invokePattern = [System.Windows.Automation.InvokePattern]::Pattern
$valuePattern = [System.Windows.Automation.ValuePattern]::Pattern
$expandPattern = [System.Windows.Automation.ExpandCollapsePattern]::Pattern
function Window-Of($App) {
  $App.Refresh()
  if ($App.HasExited) { throw "Fixture exited unexpectedly: $($App.ExitCode)" }
  if ($App.MainWindowHandle -ne [IntPtr]::Zero) {
    [System.Windows.Automation.AutomationElement]::FromHandle($App.MainWindowHandle)
  }
}

function Wait-Match($App, [scriptblock]$Find, [string]$Label, [int]$Timeout = 25) {
  $deadline = [DateTime]::UtcNow.AddSeconds($Timeout)
  $descendants = 0
  $staleReads = 0
  do {
    try {
      $root = Window-Of $App
      if ($root) {
        $nodes = @($root.FindAll($scope, $always))
        $descendants = [Math]::Max($descendants, $nodes.Count)
        if ($nodes.Count -gt 0) {
          $match = & $Find $nodes
          if ($match) { return $match }
        }
      }
    } catch [System.Windows.Automation.ElementNotAvailableException] {
      $staleReads++
    }
    Start-Sleep -Milliseconds 300
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "Timed out waiting for: $Label (max descendants=$descendants, stale reads=$staleReads)"
}

function Find-Name($Nodes, [string]$Name, $Pattern = $null) {
  foreach ($candidate in $Nodes) {
    $actual = ([string]$candidate.Current.Name -replace '\s+', ' ').Trim()
    if ($actual -ine $Name) { continue }
    if ($null -eq $Pattern) { return $candidate }
    $provider = $null
    if ($candidate.Current.IsEnabled -and $candidate.TryGetCurrentPattern($Pattern, [ref]$provider)) {
      return $provider
    }
  }
}

function Wait-FixtureReady($App) {
  $null = Wait-Match $App {
    param($Nodes)
    (Find-Name $Nodes 'Offline review interface ready') -and
      (Find-Name $Nodes 'Preview subscription' $invokePattern)
  } 'rendered fixture heading and actionable preview button' 55
  Write-Host 'Verified fixture heading and available preview button in the refreshed window.'
}

function Click-Name($App, [string]$Name) {
  $null = Wait-Match $App {
    param($Nodes)
    $action = Find-Name $Nodes $Name $invokePattern
    if ($action) { $action.Invoke(); return $true }
  } $Name
}

function Check-History($App) {
  $null = Wait-Match $App {
    param($Nodes)
    foreach ($row in $Nodes) {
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
  $null = Wait-Match $App {
    param($Nodes)
    foreach ($row in $Nodes) {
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
  Wait-FixtureReady $app
  Click-Name $app 'Preview subscription'
  $null = Wait-Match $app {
    param($Nodes)
    Find-Name $Nodes 'No saved reviews for this profile.'
  } 'empty history'
  $null = Wait-Match $app {
    param($Nodes)
    $provider = Find-Name $Nodes 'HTTPS manifest URL' $valuePattern
    if ($provider) { $provider.SetValue('https://fixture.invalid/native-review'); return $true }
  } 'manifest text input'
  Click-Name $app 'Fetch preview'
  Click-Name $app 'Save review record'
  Check-History $app
  Click-Name $app 'Close preview'
  $firstPid = $app.Id
  if (!$app.CloseMainWindow() -or !$app.WaitForExit(20000) -or $app.ExitCode -ne 0) {
    throw 'Could not close the first app normally'
  }
  Write-Host 'Verified synthetic preview and saved review; the first installed app exited normally.'

  $app = Start-Process -FilePath $exe -WorkingDirectory $installDir -PassThru
  if ($app.Id -eq $firstPid) { throw 'Expected a fresh process' }
  Wait-FixtureReady $app
  Click-Name $app 'Preview subscription'
  Check-History $app
  $current = Window-Of $app
  if (!$current) { throw 'Reopened fixture window unavailable for final assertion' }
  if (Find-Name @($current.FindAll($scope, $always)) 'Save review record') {
    throw 'A preview had already run after restarting'
  }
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
