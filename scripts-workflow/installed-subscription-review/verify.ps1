param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [string]$ReceiptPath
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Use a clean hosted runner only' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$scope = [System.Windows.Automation.TreeScope]::Descendants
$always = [System.Windows.Automation.Condition]::TrueCondition
$invokePattern = [System.Windows.Automation.InvokePattern]::Pattern
function Window-Of($App) {
  $App.Refresh()
  if ($App.HasExited) { throw "App exited unexpectedly: $($App.ExitCode)" }
  if ($App.MainWindowHandle -ne [IntPtr]::Zero) {
    [System.Windows.Automation.AutomationElement]::FromHandle($App.MainWindowHandle)
  }
}

function Wait-Ui($App, [scriptblock]$Check, [string]$Label) {
  $deadline = [DateTime]::UtcNow.AddSeconds(30)
  do {
    try {
      $root = Window-Of $App
      if ($root) {
        $nodes = @($root.FindAll($scope, $always))
        if ($nodes.Count -gt 0) {
          $result = & $Check $nodes
          if ($result) { return $result }
        }
      }
    } catch [System.Windows.Automation.ElementNotAvailableException] {}
    Start-Sleep -Milliseconds 300
  } while ([DateTime]::UtcNow -lt $deadline)
  if ($ReceiptPath -and $nodes) {
    foreach ($node in $nodes) {
      try {
        $labelText = [string]$node.Current.Name
        if ($labelText -match '^(8\.8\.37|No saved reviews|Local review history could not|Manifest SHA256: a1|Baseline at review time: b2|Added: 1)') {
          Write-Host "Review fixture: $labelText, $($node.Current.ControlType.ProgrammaticName), offscreen=$($node.Current.IsOffscreen)"
        }
      } catch [System.Windows.Automation.ElementNotAvailableException] {}
    }
  }
  throw "Timed out waiting for: $Label"
}

function Find-Name($Nodes, [string]$Name, $Pattern = $null) {
  foreach ($node in $Nodes) {
    $actual = ([string]$node.Current.Name -replace '\s+', ' ').Trim()
    if ($actual -ine $Name) { continue }
    if ($null -eq $Pattern) { return $node }
    $provider = $null
    if ($node.Current.IsEnabled -and $node.TryGetCurrentPattern($Pattern, [ref]$provider)) {
      return $provider
    }
  }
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

function Assert-NoPreview($Nodes) {
  foreach ($forbidden in @('Preview subscription', 'Fetch preview', 'HTTPS manifest URL', 'Save review record')) {
    if (Find-Name $Nodes $forbidden) { throw "Unexpected preview control while unavailable: $forbidden" }
  }
}

function Test-Visible($Nodes, [string]$Text) {
  foreach ($node in $Nodes) {
    if ((([string]$node.Current.Name -replace '\s+', '') -ieq ($Text -replace '\s+', '')) -and
        !$node.Current.IsOffscreen) { return $true }
  }
  return $false
}

function Find-Comparison($Nodes, [string]$Title) {
  foreach ($node in $Nodes) {
    if (!$node.Current.IsEnabled -or $node.Current.IsOffscreen) { continue }
    if (([string]$node.Current.Name -replace '\s+', '') -ine ($Title -replace '\s+', '')) { continue }
    $pattern = $null
    if ($node.TryGetCurrentPattern($invokePattern, [ref]$pattern) -or
        $node.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$pattern)) {
      return $pattern
    }
  }
}

function Invoke-Comparison($Control, [bool]$Open) {
  if ($Control -is [System.Windows.Automation.InvokePattern]) { $Control.Invoke() }
  elseif ($Open) { $Control.Expand() }
  else { $Control.Collapse() }
}

function Check-SavedReview($App, $Receipt) {
  if ($Receipt.version -cne '8.8.37' -or !$Receipt.localTime) { throw 'Invalid writer receipt' }
  $dot = [char]0x00b7
  $title = "8.8.37 $dot $($Receipt.localTime) $dot Baseline: b2b2b2b2$([char]0x2026)"
  $manifest = 'Manifest SHA256: ' + ('a1' * 32)
  $baseline = 'Baseline at review time: ' + ('b2' * 32)
  $counts = "Added: 1 $dot Changed: 2 $dot Removed: 3"
  $collapsed = {
    param($Nodes)
    Assert-NoPreview $Nodes
    if (!(Find-Name $Nodes 'Module subscription review history')) { return }
    if ((Find-Name $Nodes 'No saved reviews for this profile.') -or
        (Test-Visible $Nodes $manifest) -or (Test-Visible $Nodes $baseline) -or
        (Test-Visible $Nodes $counts)) { return }
    return Find-Comparison $Nodes $title
  }
  $control = Wait-Ui $App $collapsed "collapsed saved comparison with localized timestamp: $title"
  Write-Host "PASS: installed ordinary history shows the saved version, localized timestamp and baseline: $title"
  Invoke-Comparison $control $true
  $control = Wait-Ui $App {
    param($Nodes)
    Assert-NoPreview $Nodes
    if ((Test-Visible $Nodes $manifest) -and (Test-Visible $Nodes $baseline) -and
        (Test-Visible $Nodes $counts)) { return Find-Comparison $Nodes $title }
  } 'expanded saved comparison with full manifest, baseline and 1/2/3 changes'
  Write-Host 'PASS: expanded the installed comparison and verified both full digests and all change counts (1/2/3).'
  Invoke-Comparison $control $false
  $null = Wait-Ui $App $collapsed 'comparison collapsed again with the same timestamp and details hidden'
  Write-Host 'PASS: collapsed the installed comparison; details disappeared, timestamp stayed and no preview controls appeared.'
}

if (!(Test-Path -LiteralPath $Exe -PathType Leaf)) { throw 'Installed executable missing' }
$app = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path -Parent $Exe) -PassThru
try {
  $null = Find-MitMWindow $app
  $null = Wait-Ui $app {
    param($Nodes)
    $names = @($Nodes | ForEach-Object { ([string]$_.Current.Name -replace '\s+', ' ').Trim() })
    $paused = @($names | Where-Object { $_ -like '*HTTPS decryption is temporarily unavailable while original routing inheritance is being implemented.*' })
    $notice = @($names | Where-Object { $_ -like '*Live subscription preview is unavailable in this build or routing mode.*' })
    $history = Find-Name $Nodes 'Review history' $invokePattern
    if ($paused.Count -and $notice.Count -and $history) {
      Assert-NoPreview $Nodes
      $history.Invoke()
      return $true
    }
  } 'paused-routing message, preview unavailable, and actionable history'
  if ($ReceiptPath) {
    $receipt = Get-Content -LiteralPath $ReceiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Check-SavedReview $app $receipt
  } else {
    $null = Wait-Ui $app {
      param($Nodes)
      if ((Find-Name $Nodes 'Module subscription review history') -and
          (Find-Name $Nodes 'No saved reviews for this profile.')) {
        Assert-NoPreview $Nodes
        return $true
      }
    } 'history-only dialog without a preview form'
  }
  if (Get-Service -Name clash_verge_service,clash_verge_service_dev -ErrorAction SilentlyContinue) {
    throw 'Unexpected product service in the clean runner'
  }
  Write-Host 'PASS: ordinary package shows preview unavailable and opens local history without exposing a preview submission.'
} finally {
  if (!$app.HasExited) {
    Stop-Process -Id $app.Id -Force
    if (!$app.WaitForExit(20000)) { throw 'Installed app teardown timed out' }
  }
}
