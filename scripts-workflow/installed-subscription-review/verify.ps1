param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$ManifestUrl
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Use a clean hosted runner only' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$scope = [System.Windows.Automation.TreeScope]::Descendants
$always = [System.Windows.Automation.Condition]::TrueCondition
$invokePattern = [System.Windows.Automation.InvokePattern]::Pattern
$valuePattern = [System.Windows.Automation.ValuePattern]::Pattern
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
  if ($App.HasExited) { throw "App exited unexpectedly: $($App.ExitCode)" }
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
function Find-MitMWindow($App) {
  $buttonType = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button
  )
  $navName = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::NameProperty, 'MITM',
    [System.Windows.Automation.PropertyConditionFlags]::IgnoreCase
  )
  $navFilter = [System.Windows.Automation.AndCondition]::new($navName, $buttonType)
  $owned = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $App.Id
  )
  $deadline = [DateTime]::UtcNow.AddSeconds(55)
  $ownedWindows = 0
  $navMatches = 0
  $staleReads = 0
  do {
    try {
      $main = Window-Of $App
      $desktop = [System.Windows.Automation.AutomationElement]::RootElement
      $windows = $desktop.FindAll([System.Windows.Automation.TreeScope]::Children, $owned)
      $ownedWindows = [Math]::Max($ownedWindows, $windows.Count)
      foreach ($window in (@($main) + @($windows))) {
        if (!$window -or $window.Current.ProcessId -ne $App.Id -or $window.Current.IsOffscreen) { continue }
        $buttons = $window.FindAll($scope, $navFilter)
        $navMatches = [Math]::Max($navMatches, $buttons.Count)
        if ($buttons.Count -eq 1 -and $buttons.Item(0).Current.IsEnabled) {
          $provider = $null
          if ($buttons.Item(0).TryGetCurrentPattern($invokePattern, [ref]$provider)) {
            $provider.Invoke()
            Write-Host "Opened MITM navigation in the installed process ($($App.Id))."
            return $window
          }
        }
      }
    } catch [System.Windows.Automation.ElementNotAvailableException] {
      $staleReads++
    }
    Start-Sleep -Milliseconds 500
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "MITM navigation not actionable within 55s (PID=$($App.Id), own windows=$ownedWindows, matching buttons=$navMatches, stale reads=$staleReads)"
}

function Navigate-PausedReview($App) {
  $Root = Find-MitMWindow $App
  $null = Wait-Match {
    foreach ($element in $Root.FindAll($scope, $always)) {
      $name = ([string]$element.Current.Name -replace '\s+', ' ').Trim()
      if ($name.Contains('HTTPS decryption is temporarily unavailable while original routing inheritance is being implemented.')) { return $true }
    }
  } 'routing paused banner'
  if (Find-Name $Root 'Profile Modules') { throw 'Module management must stay hidden while paused' }
  Click-Name $Root 'Preview subscription'
  $null = Wait-Match { Find-Name $Root 'Module subscription preview' } 'preview dialog'
  return $Root
}

function Check-SavedReview($Root) {
  $null = Wait-Match {
    foreach ($row in $Root.FindAll($scope, $always)) {
      if ($row.Current.Name -match '^1\.0\.0(?:\s|$)' -and !$row.Current.IsOffscreen) { return $true }
    }
  } 'saved review for test version 1.0.0'
}

if (!(Test-Path -LiteralPath $Exe -PathType Leaf)) { throw 'Installed executable missing' }
if ($ManifestUrl -notmatch '^https://raw\.githubusercontent\.com/dompling/NetVerge/[a-f0-9]{40}/scripts-workflow/installed-subscription-review/manifest\.yaml$') {
  throw 'Use only the pinned metadata fixture in this repository'
}

$app = $null
try {
  $app = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path -Parent $Exe) -PassThru
  $root = Navigate-PausedReview $app
  $null = Wait-Match { Find-Name $root 'No saved reviews for this profile.' } 'empty history'
  $provider = Wait-Match { Find-Name $root 'HTTPS manifest URL' $valuePattern } 'manifest text input'
  $provider.SetValue($ManifestUrl)
  Click-Name $root 'Fetch preview'
  $null = Wait-Match { Find-Name $root 'NetVerge Acceptance Fixture (1.0.0)' } 'synthetic manifest preview'
  $null = Wait-Match { Find-Name $root 'No rule or script definition changes.' } 'empty manifest diff'
  Click-Name $root 'Save review record'
  Check-SavedReview $root
  Click-Name $root 'Close preview'
  Write-Host 'PASS: ordinary installed app previewed and saved metadata with routing paused.'

  Stop-Process -Id $app.Id -Force
  if (!$app.WaitForExit(20000)) { throw 'First process did not exit' }

  $app = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path -Parent $Exe) -PassThru
  $root = Navigate-PausedReview $app
  Check-SavedReview $root
  if (Find-Name $root 'Save review record') { throw 'A new preview was loaded after reopening' }
  if (Get-Service -Name clash_verge_service,clash_verge_service_dev -ErrorAction SilentlyContinue) {
    throw 'Unexpected product service after preview and restart'
  }
  Write-Host 'PASS: ordinary installed app reopened saved history without fetching again; routing remained paused.'
} finally {
  if ($app -and !$app.HasExited) {
    Stop-Process -Id $app.Id -Force
    if (!$app.WaitForExit(20000)) { throw 'Installed app teardown timed out' }
  }
}
