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

function Wait-SyntheticPreview($Root) {
  $deadline = [DateTime]::UtcNow.AddSeconds(25)
  $sawBusy = $false
  $sawFixture = $false
  $sawEmptyDiff = $false
  $sawSave = $false
  do {
    $save = Find-Name $Root 'Save review record' $invokePattern
    $sawSave = $sawSave -or ($null -ne $save)
    $names = @($Root.FindAll($scope, $always) | ForEach-Object {
      ([string]$_.Current.Name -replace '\s+', ' ').Trim()
    })
    foreach ($name in $names) {
      if ($name -match 'NetVerge Acceptance Fixture\s*\(1\.0\.0\)') { $sawFixture = $true }
      if ($name -like '*No rule or script definition changes.*') { $sawEmptyDiff = $true }
      if ($name -match '^Fetching(?:\u2026|\.{3})?$') { $sawBusy = $true }
      if ($name -match 'Subscription source returned HTTP ([0-9]{3})') { throw "App reported fixture HTTP status $($Matches[1])" }
      if ($name -match 'Cannot resolve subscription source') { throw 'App reported DNS resolution failure' }
      if ($name -match 'Cannot fetch subscription manifest over HTTPS') { throw 'App reported HTTPS fetch failure' }
      if ($name -match 'Subscription preview timed out') { throw 'App reported a fetch timeout' }
      if ($name -match 'active profile changed|active profile workspace|no active profile') { throw 'App reported that the synthetic profile workspace was not active' }
      if ($name -match 'Subscription source must resolve only to public addresses|Subscription manifest must use identity encoding') {
        throw 'App rejected the synthetic fixture under its existing source policy'
      }
    }
    if ($save -and $sawFixture -and $sawEmptyDiff) {
      Write-Host 'Verified synthetic manifest name, version, and empty diff in the installed app.'
      return
    }
    Start-Sleep -Milliseconds 300
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "Synthetic preview not confirmed (fetching=$sawBusy, fixture title=$sawFixture, empty diff=$sawEmptyDiff, save actionable=$sawSave)"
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

$response = Invoke-WebRequest -Uri $ManifestUrl -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15
$expected = @('kind: netverge-module', 'schema: 1', 'id: com.example.netverge.acceptance', 'name: NetVerge Acceptance Fixture', "version: '1.0.0'") -join "`n"
$body = $response.Content
if ($body -is [byte[]]) { $body = [System.Text.Encoding]::UTF8.GetString($body) }
$fixture = ([string]$body -replace "`r`n", "`n").TrimEnd()
if ($response.StatusCode -ne 200 -or $fixture -cne $expected) {
  throw 'Pinned test fixture did not return the expected metadata-only manifest'
}
Write-Host 'Verified the pinned metadata-only test fixture independently of the app.'

$app = $null
try {
  $app = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path -Parent $Exe) -PassThru
  $root = Navigate-PausedReview $app
  $null = Wait-Match { Find-Name $root 'No saved reviews for this profile.' } 'empty history'
  $provider = Wait-Match { Find-Name $root 'HTTPS manifest URL' $valuePattern } 'manifest text input'
  $provider.SetValue($ManifestUrl)
  $null = Wait-Match {
    $field = Find-Name $root 'HTTPS manifest URL' $valuePattern
    if ($field -and $field.Current.Value -ceq $ManifestUrl) { return $true }
  } 'pinned fixture URL reflected in the input'
  Click-Name $root 'Fetch preview'
  Write-Host 'Submitted the pinned metadata-only fixture in the installed app.'
  Wait-SyntheticPreview $root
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
