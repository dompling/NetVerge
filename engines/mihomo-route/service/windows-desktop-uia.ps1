param(
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][ValidateSet('Open', 'EnableService', 'DisableService', 'ServicePending', 'Restart', 'Healthy', 'FillRule', 'AddSecondRule', 'ConflictSecondRule', 'ToggleSecondRule', 'MoveUpSecondRule', 'DeleteSecondRule', 'OpenRequestRule', 'FillRequestRule', 'OpenPathRule', 'FillPathRule', 'OpenBodyRule', 'FillBodyRule', 'ToggleRule', 'DeleteRule', 'RuleHits', 'RuleHitsZero', 'RecentRequests', 'FilterRecent', 'InspectRecent', 'ClearRecent', 'RecentEmpty', 'PauseRecent', 'ResumeRecent', 'RecentPathVisible', 'ModulePending', 'ModuleActive', 'ModuleUpdatePending', 'ApproveModule', 'RefreshMitm', 'OpenPreviewPanel', 'ArmPreview', 'PreviewCaptured', 'CopyHar', 'CopyCurl', 'ReadExportClipboard', 'OpenHarSave', 'CancelHarSave', 'ConfirmHarSave', 'HarSaveCancelled', 'HarSaveComplete', 'ReplayPrepare', 'ReplayConfirm', 'ReplayComplete', 'ScriptReview', 'ScriptCancel', 'ScriptAuthorize', 'ScriptGranted', 'ScriptNotGranted', 'ScriptRevoke', 'OpenSubscription', 'FetchSubscription', 'ReadSubscription', 'CloseSubscription', 'Inspect')][string]$Action,
    [string]$ModuleVersion,
    [string]$HarPath,
    [string]$PreviewSource
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$process = Get-Process -Name 'NetVerge-MITM' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $App -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
if (!$process) { exit 0 }

$root = [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
$scope = [Windows.Automation.TreeScope]::Descendants
$nameProperty = [Windows.Automation.AutomationElement]::NameProperty
$invoke = [Windows.Automation.InvokePattern]::Pattern

function Find-Element([string]$Name, [Windows.Automation.ControlType]$Type) {
    $condition = [Windows.Automation.PropertyCondition]::new($nameProperty, $Name, [Windows.Automation.PropertyConditionFlags]::IgnoreCase)
    if ($Type) {
        $kind = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ControlTypeProperty, $Type)
        $condition = [Windows.Automation.AndCondition]::new($condition, $kind)
    }
    return $root.FindFirst($scope, $condition)
}

# These are public synthetic fixture inputs, never credentials.
function Read-EditValue([string]$Label) {
    $field = Find-Element $Label ([Windows.Automation.ControlType]::Edit)
    if (!$field) { return $null }
    $pattern = $null
    if (!$field.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$pattern)) { return $null }
    return $pattern.Current.Value
}

function Find-HarSaveDialog {
    $title = [Windows.Automation.PropertyCondition]::new($nameProperty, 'Export sanitized HAR')
    $owner = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty, [int]$process.Id)
    $match = [Windows.Automation.AndCondition]::new($title, $owner)
    $desktop = [Windows.Automation.AutomationElement]::RootElement
    $dialog = $desktop.FindFirst([Windows.Automation.TreeScope]::Children, $match)
    if (!$dialog) { $dialog = $root.FindFirst($scope, $match) }
    if ($dialog -and $dialog.Current.ControlType -eq [Windows.Automation.ControlType]::Window) { return $dialog }
}

switch ($Action) {
    'Open' {
        if (Find-Element 'Windows MITM service mode') { 'OK'; break }
        $continue = Find-Element 'CONTINUE WITH SIDECAR'
        if ($continue -and $continue.Current.IsEnabled) {
            $continue.GetCurrentPattern($invoke).Invoke()
            'CONTINUED'
            break
        }
        $button = Find-Element 'MITM' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) {
            $button.GetCurrentPattern($invoke).Invoke()
            # Navigation is asynchronous. Only the actual MITM page marker
            # at the start of a later poll constitutes readiness.
            'NAVIGATING'
        }
    }
    { $_ -in 'EnableService', 'DisableService' } {
        $element = Find-Element 'Windows MITM service mode' ([Windows.Automation.ControlType]::Button)
        if (!$element -or !$element.Current.IsEnabled) { break }

        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $element.SetFocus()
        Start-Sleep -Milliseconds 150
        $element = Find-Element 'Windows MITM service mode' ([Windows.Automation.ControlType]::Button)
        if (!$element -or !$element.Current.IsEnabled -or !$element.Current.HasKeyboardFocus) { break }
        $keys.SendKeys(' ')
        'DISPATCHED keyboard'
    }
    'ServicePending' {
        $button = Find-Element 'Restart' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) { 'OK' }
    }
    'Restart' {
        $button = Find-Element 'Restart'
        if ($button -and $button.Current.IsEnabled) {
            try { $button.GetCurrentPattern($invoke).Invoke() }
            catch [Windows.Automation.ElementNotAvailableException] { }
            'OK'
        }
    }
    { $_ -in 'OpenRequestRule', 'OpenPathRule', 'OpenBodyRule' } {
        $label = switch ($Action) {
            'OpenPathRule' { 'URL path rewrite' }
            'OpenBodyRule' { 'Response body rewrite' }
            default { 'Request header rewrite' }
        }
        $button = Find-Element $label ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) {
            $toggle = $null
            if ($button.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$toggle)) {
                if ($toggle.Current.ToggleState -eq [Windows.Automation.ToggleState]::On) { 'OK'; break }
                $toggle.Toggle()
                Start-Sleep -Milliseconds 200
                if ($toggle.Current.ToggleState -eq [Windows.Automation.ToggleState]::On) { 'OK'; break }
            }
            $keys = New-Object -ComObject WScript.Shell
            if (!$keys.AppActivate($process.Id)) { break }
            $button.SetFocus()
            Start-Sleep -Milliseconds 150
            if (!$button.Current.HasKeyboardFocus) { break }
            $keys.SendKeys(' ')
            Start-Sleep -Milliseconds 200
            'OK'
        }
    }
    { $_ -in 'FillRule', 'FillRequestRule', 'FillPathRule', 'FillBodyRule' } {
        $add = Find-Element 'Add rule' ([Windows.Automation.ControlType]::Button)
        if ($add) { $add.GetCurrentPattern($invoke).Invoke(); break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $fields = [ordered]@{'MITM hostname'='api.example.test'; 'Exact path'='/demo'; 'X- header name'='X-NetVerge-Test'; 'Header value'='1'}
        if ($Action -eq 'FillRequestRule') {
            $fields = [ordered]@{'MITM hostname'='api.example.test'; 'Exact path'='/demo'; 'X-Custom- header name'='X-Custom-NetVerge-Test'; 'Header value'='rewritten'}
        }
        if ($Action -eq 'FillPathRule') {
            $fields = [ordered]@{'MITM hostname'='api.example.test'; 'Exact path'='/demo'; 'Target path'='/changed'}
        }
        if ($Action -eq 'FillBodyRule') {
            $fields = [ordered]@{'MITM hostname'='api.example.test'; 'Exact path'='/demo'; 'Search text'='netverge-windows-tun-origin'; 'Replacement text'='netverge-body-rewritten'}
        }
        foreach ($label in $fields.Keys) {
            $field = Find-Element $label ([Windows.Automation.ControlType]::Edit)
            if (!$field -or !$field.Current.IsEnabled) { return }
            $field.SetFocus()
            Start-Sleep -Milliseconds 150
            if (!$field.Current.HasKeyboardFocus) { return }
            # Keyboard injection is asynchronous in WebView2. Confirm the
            # actual edit value before moving focus, instead of assuming that
            # SendKeys delivered its entire sequence.
            if ((Read-EditValue $label) -cne $fields[$label]) {
                $keys.SendKeys('^a')
                Start-Sleep -Milliseconds 100
                $keys.SendKeys($fields[$label])
                $deadline = [DateTime]::UtcNow.AddSeconds(2)
                while ((Read-EditValue $label) -cne $fields[$label] -and [DateTime]::UtcNow -lt $deadline) {
                    Start-Sleep -Milliseconds 100
                }
                if ((Read-EditValue $label) -cne $fields[$label]) { return }
            }
            $keys.SendKeys('{TAB}')
            Start-Sleep -Milliseconds 150
            $field = Find-Element $label ([Windows.Automation.ControlType]::Edit)
            if (!$field -or $field.Current.HasKeyboardFocus) { return }
        }
        foreach ($label in $fields.Keys) {
            if ((Read-EditValue $label) -cne $fields[$label]) { return }
        }
        'OK'
    }
    { $_ -in 'AddSecondRule', 'ConflictSecondRule' } {
        if (!(Find-Element 'MITM hostname #2' ([Windows.Automation.ControlType]::Edit))) {
            $add = Find-Element 'Add another rule' ([Windows.Automation.ControlType]::Button)
            if ($add -and $add.Current.IsEnabled) { $add.GetCurrentPattern($invoke).Invoke() }
            break
        }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $fields = [ordered]@{'MITM hostname #2'='api.example.test'; 'Exact path #2'='/demo'; 'X- header name #2'='X-NetVerge-Extra'; 'Header value #2'='second'}
        if ($Action -eq 'ConflictSecondRule') {
            $fields = [ordered]@{'X- header name #2'='X-NetVerge-Test'; 'Header value #2'='override'}
        }
        foreach ($label in $fields.Keys) {
            $field = Find-Element $label ([Windows.Automation.ControlType]::Edit)
            if (!$field -or !$field.Current.IsEnabled) { return }
            $field.SetFocus()
            Start-Sleep -Milliseconds 150
            if (!$field.Current.HasKeyboardFocus) { return }
            if ((Read-EditValue $label) -cne $fields[$label]) {
                $keys.SendKeys('^a')
                Start-Sleep -Milliseconds 100
                $keys.SendKeys($fields[$label])
                $deadline = [DateTime]::UtcNow.AddSeconds(2)
                while ((Read-EditValue $label) -cne $fields[$label] -and [DateTime]::UtcNow -lt $deadline) {
                    Start-Sleep -Milliseconds 100
                }
                if ((Read-EditValue $label) -cne $fields[$label]) { return }
            }
            $keys.SendKeys('{TAB}')
            Start-Sleep -Milliseconds 150
            $field = Find-Element $label ([Windows.Automation.ControlType]::Edit)
            if (!$field -or $field.Current.HasKeyboardFocus) { return }
        }
        foreach ($label in $fields.Keys) {
            if ((Read-EditValue $label) -cne $fields[$label]) { return }
        }
        'OK'
    }
    { $_ -in 'ToggleRule', 'ToggleSecondRule', 'MoveUpSecondRule', 'DeleteSecondRule' } {
        $label = switch ($Action) {
            'ToggleRule' { 'Enable rule' }
            'ToggleSecondRule' { 'Enable rule #2' }
            'MoveUpSecondRule' { 'Move up #2' }
            'DeleteSecondRule' { 'Delete #2' }
        }
        $button = Find-Element $label ([Windows.Automation.ControlType]::Button)
        if (!$button -or !$button.Current.IsEnabled) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $button.SetFocus()
        Start-Sleep -Milliseconds 150
        if (!$button.Current.HasKeyboardFocus) { break }
        $keys.SendKeys(' ')
        'OK'
    }
    'DeleteRule' {
        $button = Find-Element 'Delete' ([Windows.Automation.ControlType]::Button)
        if ($button) { $button.GetCurrentPattern($invoke).Invoke(); 'OK' }
    }
    { $_ -in 'RuleHits', 'RuleHitsZero' } {
        # WebView2 may expose an accessible live status as a group rather than
        # Text. Match its entire localized (English fixture) label and count.
        # Never match unrelated digits such as a fingerprint or traffic rate.
        $elements = $root.FindAll($scope, [Windows.Automation.Condition]::TrueCondition)
        foreach ($element in $elements) {
            if ($element.Current.IsOffscreen) { continue }
            if ($element.Current.Name -match '^Hits this worker session\s*\u00b7\s*(0|[1-9][0-9]*)$') {
                $count = [uint32]$Matches[1]
                if (($Action -eq 'RuleHits' -and $count -gt 0) -or
                    ($Action -eq 'RuleHitsZero' -and $count -eq 0)) {
                    'OK'
                    break
                }
            }
        }
    }
    'RecentRequests' {
        $row = Find-Element ("GET api.example.test/demo " + [char]0xb7 + " 200 " + [char]0xb7 + " URL path rewrite")
        if ($row) { 'OK'; break }
        $button = Find-Element 'Recent requests' ([Windows.Automation.ControlType]::Button)
        if ($button -and !(Find-Element ("GET api.example.test/demo " + [char]0xb7 + " 200"))) {
            $keys = New-Object -ComObject WScript.Shell
            if (!$keys.AppActivate($process.Id)) { break }
            $button.SetFocus()
            if ($button.Current.HasKeyboardFocus) { $keys.SendKeys(' '); Start-Sleep -Milliseconds 500 }
        }
    }
    'FilterRecent' {
        $search = Find-Element 'Search hostname or path' ([Windows.Automation.ControlType]::Edit)
        $select = Find-Element 'Matched rules' ([Windows.Automation.ControlType]::ComboBox)
        if (!$search -or !$select) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $search.SetFocus()
        $keys.SendKeys('^a')
        $keys.SendKeys('/demo/other')
        Start-Sleep -Milliseconds 200
        $select.SetFocus()
        # The last option shows requests with no matched rule.
        $keys.SendKeys('{END}')
        Start-Sleep -Milliseconds 200
        $row = Find-Element ("GET api.example.test/demo/other " + [char]0xb7 + " 200 " + [char]0xb7 + " No match")
        if (!$row) { break }
        # Move up to URL path rewrite: /demo/other must now disappear.
        $keys.SendKeys('{UP}')
        Start-Sleep -Milliseconds 200
        if (!(Find-Element 'No requests match these filters.')) { break }
        $search.SetFocus()
        $keys.SendKeys('^a')
        $keys.SendKeys('{BACKSPACE}')
        Start-Sleep -Milliseconds 200
        if (Find-Element ("GET api.example.test/demo " + [char]0xb7 + " 200 " + [char]0xb7 + " URL path rewrite")) { 'OK' }
    }
    'InspectRecent' {
        $limit = Find-Element 'Up to 20 completed requests (12 KB memory cap); sensitive headers redacted.'
        $reqRedacted = Find-Element 'authorization: [redacted]'
        $resRedacted = Find-Element 'set-cookie: [redacted]'
        $resPath = Find-Element 'x-observed-path: /changed?id=7&id=8&raw=a%2Fb'
        if ($limit -and $reqRedacted -and $resRedacted -and $resPath) {
            $elements = $root.FindAll($scope, [Windows.Automation.Condition]::TrueCondition)
            $leaked = $false
            $timed = $false
            $hasHost = $false
            foreach ($element in $elements) {
                $name = $element.Current.Name
                if ($name -match 'client-sensitive-secret|origin-sensitive-secret') { $leaked = $true }
                if ($name -match '^host: api\.example\.test(?::443)?$') { $hasHost = $true }
                if ($name -match '^Completed\s*\u00b7\s*\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\s*\u00b7\s*(0|[1-9][0-9]*) ms$') { $timed = $true }
            }
            if (!$leaked -and $hasHost -and $timed) { 'OK'; break }
        }
        $details = Find-Element ("Details GET api.example.test/demo " + [char]0xb7 + " 200") ([Windows.Automation.ControlType]::Button)
        if ($details -and !$reqRedacted) {
            $keys = New-Object -ComObject WScript.Shell
            if (!$keys.AppActivate($process.Id)) { break }
            $details.SetFocus()
            if ($details.Current.HasKeyboardFocus) { $keys.SendKeys(' '); Start-Sleep -Milliseconds 400 }
        }
    }
    'ClearRecent' {
        if (Find-Element 'No completed requests in this worker session.') { 'OK'; break }
        $button = Find-Element 'Clear requests' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) {
            $keys = New-Object -ComObject WScript.Shell
            if (!$keys.AppActivate($process.Id)) { break }
            $button.SetFocus()
            if ($button.Current.HasKeyboardFocus) { $keys.SendKeys(' '); Start-Sleep -Milliseconds 400 }
        }
    }
    { $_ -in 'PauseRecent', 'ResumeRecent' } {
        $source, $target = if ($Action -eq 'PauseRecent') { 'Pause updates', 'Resume updates' } else { 'Resume updates', 'Pause updates' }
        if (Find-Element $target ([Windows.Automation.ControlType]::Button)) { 'OK'; break }
        $button = Find-Element $source ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) { $button.GetCurrentPattern($invoke).Invoke() }
    }
    'RecentPathVisible' {
        if (Find-Element ("GET api.example.test/demo " + [char]0xb7 + " 200 " + [char]0xb7 + " URL path rewrite")) { 'OK' }
    }
    'RecentEmpty' {
        if (Find-Element 'No completed requests in this worker session.') { 'OK' }
    }
    { $_ -in 'ModulePending', 'ModuleUpdatePending', 'ModuleActive' } {
        if (!$ModuleVersion) { throw 'Expected module fixture version is required' }
        if (!(Find-Element "Desktop Approval Fixture ($ModuleVersion)")) { break }
        $expectedState = switch ($Action) {
            'ModulePending' { 'Pending approval' }
            'ModuleUpdatePending' { 'Modified (review required)' }
            'ModuleActive' { 'Active' }
        }
        if (!(Find-Element $expectedState)) { break }
        if ($Action -eq 'ModuleActive') {
            $switch = Find-Element 'Enable module com.example.desktop-approval'
            if (!$switch -or !$switch.Current.IsEnabled -or (Find-Element 'Approve' ([Windows.Automation.ControlType]::Button))) { break }
        }
        'OK'
    }
    'OpenSubscription' {
        if (Find-Element 'HTTPS manifest URL' ([Windows.Automation.ControlType]::Edit)) { 'OK'; break }
        $button = Find-Element 'Preview subscription' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) { $button.GetCurrentPattern($invoke).Invoke(); 'OK' }
    }
    'FetchSubscription' {
        if (!$PreviewSource -or $PreviewSource -notmatch '^https://raw\.githubusercontent\.com/[A-Za-z0-9_./-]+$') {
            throw 'Expected an immutable GitHub fixture URL'
        }
        $field = Find-Element 'HTTPS manifest URL' ([Windows.Automation.ControlType]::Edit)
        if (!$field -or !$field.Current.IsEnabled) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $field.SetFocus()
        if (!$field.Current.HasKeyboardFocus) { break }
        if ((Read-EditValue 'HTTPS manifest URL') -cne $PreviewSource) {
            $keys.SendKeys('^a')
            $keys.SendKeys($PreviewSource)
            $deadline = [DateTime]::UtcNow.AddSeconds(3)
            while ((Read-EditValue 'HTTPS manifest URL') -cne $PreviewSource -and [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 80
            }
            if ((Read-EditValue 'HTTPS manifest URL') -cne $PreviewSource) { break }
        }
        $button = Find-Element 'Fetch preview' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) { $button.GetCurrentPattern($invoke).Invoke(); 'DISPATCHED' }
    }
    'ReadSubscription' {
        if (!(Find-Element 'HTTPS manifest URL' ([Windows.Automation.ControlType]::Edit))) { break }
        $names = @($root.FindAll($scope, [Windows.Automation.Condition]::TrueCondition) | ForEach-Object {
            $n = $_.Current.Name
            if ($n -match '^(Manifest SHA256: |Approved module SHA256: |Added: |Removed: |Changed: |Not downloaded: |Subscription source returned HTTP )') { $n }
        })
        ConvertTo-Json -InputObject $names -Compress
    }
    'CloseSubscription' {
        $button = Find-Element 'Close preview' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) { $button.GetCurrentPattern($invoke).Invoke(); 'OK' }
    }
    'ApproveModule' {
        if (!$ModuleVersion) { throw 'Expected module fixture version is required' }
        if (!(Find-Element "Desktop Approval Fixture ($ModuleVersion)")) { break }
        $button = Find-Element 'Approve' ([Windows.Automation.ControlType]::Button)
        if ($button -and $button.Current.IsEnabled) {
            $button.GetCurrentPattern($invoke).Invoke()
            'OK'
        }
    }
    { $_ -in 'ScriptReview', 'ScriptCancel', 'ScriptAuthorize', 'ScriptGranted', 'ScriptNotGranted', 'ScriptRevoke' } {
        $dialog = Find-Element 'Authorize module scripts'
        $grant = Find-Element 'Authorize this session' ([Windows.Automation.ControlType]::Button)
        $review = Find-Element 'Review script consent' ([Windows.Automation.ControlType]::Button)
        $revoke = Find-Element 'Revoke script consent' ([Windows.Automation.ControlType]::Button)
        switch ($Action) {
            'ScriptReview' {
                if ($dialog -and $grant -and $grant.Current.IsEnabled) { 'OK'; break }
                if ($review -and $review.Current.IsEnabled) { $review.GetCurrentPattern($invoke).Invoke() }
            }
            'ScriptCancel' {
                if (!$dialog -and !$grant -and $review -and $review.Current.IsEnabled) { 'OK'; break }
                $cancel = Find-Element 'Cancel' ([Windows.Automation.ControlType]::Button)
                if ($dialog -and $cancel -and $cancel.Current.IsEnabled) { $cancel.GetCurrentPattern($invoke).Invoke() }
            }
            'ScriptAuthorize' {
                if ($dialog -and $grant -and $grant.Current.IsEnabled) {
                    $grant.GetCurrentPattern($invoke).Invoke()
                    'DISPATCHED'
                }
            }
            'ScriptGranted' {
                if ($revoke -and $revoke.Current.IsEnabled -and !$grant) { 'OK' }
            }
            'ScriptNotGranted' {
                if ($review -and $review.Current.IsEnabled -and !$revoke -and !$grant) { 'OK' }
            }
            'ScriptRevoke' {
                if ($revoke -and $revoke.Current.IsEnabled) {
                    $revoke.GetCurrentPattern($invoke).Invoke()
                    'DISPATCHED'
                }
            }
        }
    }
    { $_ -in 'Healthy', 'RefreshMitm' } {
        if ($Action -eq 'Healthy') {
            if (Find-Element 'Local link healthy') { 'OK'; break }
            if (!(Find-Element 'Windows MITM service mode')) {
                $nav = Find-Element 'MITM' ([Windows.Automation.ControlType]::Button)
                if ($nav -and $nav.Current.IsEnabled) { $nav.GetCurrentPattern($invoke).Invoke() }
                break
            }
        }
        # The icon contributes a zero-width character to WebView2's accessible name.
        $buttons = $root.FindAll($scope, [Windows.Automation.PropertyCondition]::new(
            [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button))
        $refresh = $buttons | Where-Object { ($_.Current.Name -replace '[\p{Cf}\s]', '') -eq 'Refresh' } | Select-Object -First 1
        if ($refresh -and $refresh.Current.IsEnabled) {
            $refresh.GetCurrentPattern($invoke).Invoke()
            if ($Action -eq 'RefreshMitm') { 'OK' }
        }
    }
    { $_ -in 'OpenPreviewPanel', 'ArmPreview' } {
        # Recent requests exposes an expandable button in WebView2, not
        # necessarily InvokePattern. Reuse the focused Space activation used
        # by RecentRequests and verify the actual UI state on the next poll.
        $capture = Find-Element 'Capture next JSON response' ([Windows.Automation.ControlType]::Button)
        if ($Action -eq 'OpenPreviewPanel' -and $capture) { 'OK'; break }
        if ($Action -eq 'ArmPreview' -and (Find-Element 'Capture requested (30-second window)')) { 'OK'; break }
        $button = if ($Action -eq 'ArmPreview') { $capture } else {
            Find-Element 'Recent requests' ([Windows.Automation.ControlType]::Button)
        }
        if (!$button -or !$button.Current.IsEnabled) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $button.SetFocus()
        Start-Sleep -Milliseconds 150
        if (!$button.Current.HasKeyboardFocus) { break }
        $keys.SendKeys(' ')
        Start-Sleep -Milliseconds 500
    }
    'PreviewCaptured' {
        $preview = Find-Element 'Response preview: {"marker":"netverge-map-local-v2","path":"/demo"}'
        if ($preview) { 'OK'; break }
        $details = Find-Element ("Details GET api.example.test/demo " + [char]0xb7 + " 201") ([Windows.Automation.ControlType]::Button)
        if ($details -and $details.Current.IsEnabled) {
            $keys = New-Object -ComObject WScript.Shell
            if (!$keys.AppActivate($process.Id)) { break }
            $details.SetFocus()
            if ($details.Current.HasKeyboardFocus) { $keys.SendKeys(' '); Start-Sleep -Milliseconds 400 }
        }
    }
    { $_ -in 'CopyHar', 'CopyCurl', 'OpenHarSave' } {
        $label, $notice = if ($Action -eq 'CopyHar') {
            'Copy sanitized HAR', 'Sanitized HAR copied'
        } elseif ($Action -eq 'CopyCurl') {
            'Copy sanitized cURL', 'Sanitized cURL copied'
        } else { 'Save sanitized HAR', '' }
        if ($notice -and (Find-Element $notice)) { 'OK'; break }
        $button = Find-Element $label ([Windows.Automation.ControlType]::Button)
        if (!$button -or !$button.Current.IsEnabled) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $button.SetFocus()
        Start-Sleep -Milliseconds 150
        if (!$button.Current.HasKeyboardFocus) { break }
        $keys.SendKeys(' ')
        if ($Action -eq 'OpenHarSave') { 'DISPATCHED'; break }
        Start-Sleep -Milliseconds 500
    }
    { $_ -in 'CancelHarSave', 'ConfirmHarSave' } {
        $dialog = Find-HarSaveDialog
        if (!$dialog) { break }
        if (!$HarPath -or ![IO.Path]::IsPathRooted($HarPath) -or [IO.Path]::GetExtension($HarPath) -ne '.har' -or (Test-Path -LiteralPath $HarPath)) {
            throw 'Expected an unused HAR fixture path'
        }

        # The hosted runner exposes the common dialog's native Edit and Buttons as UIA Panes.
        # Restrict control lookup to this dialog and verify native focus before typing.
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class HarSaveDialog {
    private delegate bool Visitor(IntPtr hwnd, IntPtr data);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, Visitor visit, IntPtr data);
    [DllImport("user32.dll")] private static extern int GetDlgCtrlID(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr hwnd, StringBuilder name, int count);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr hwnd);
    [StructLayout(LayoutKind.Sequential)]
    private struct GuiThreadInfo {
        public int size, flags;
        public IntPtr active, focus, capture, menuOwner, moveSize, caret;
        public int left, top, right, bottom;
    }
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern bool GetGUIThreadInfo(uint thread, ref GuiThreadInfo info);
    [DllImport("user32.dll", ExactSpelling = true)] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr GetText(IntPtr hwnd, uint msg, IntPtr count, StringBuilder value);
    [DllImport("user32.dll", ExactSpelling = true)] private static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);

    private static IntPtr Control(IntPtr dialog, int id, string kind) {
        IntPtr result = IntPtr.Zero;
        int count = 0;
        EnumChildWindows(dialog, delegate(IntPtr hwnd, IntPtr unused) {
            if (GetDlgCtrlID(hwnd) != id || !IsWindowVisible(hwnd)) return true;
            var name = new StringBuilder(64);
            GetClassName(hwnd, name, name.Capacity);
            if (String.Equals(name.ToString(), kind, StringComparison.OrdinalIgnoreCase)) { result = hwnd; count++; }
            return true;
        }, IntPtr.Zero);
        if (count != 1 || !IsWindowEnabled(result))
            throw new InvalidOperationException("HAR dialog: expected one enabled " + kind + " (ID " + id + "); visible matches: " + count);
        return result;
    }

    public static IntPtr FocusFileName(IntPtr dialog) {
        if (dialog == IntPtr.Zero || GetForegroundWindow() != dialog)
            throw new InvalidOperationException("HAR dialog is not the foreground window");
        var field = Control(dialog, 1001, "Edit");
        SendMessageW(dialog, 0x0028 /* WM_NEXTDLGCTL */, field, (IntPtr)1);
        var gui = new GuiThreadInfo();
        gui.size = Marshal.SizeOf(typeof(GuiThreadInfo));
        if (!GetGUIThreadInfo(0, ref gui) || gui.focus != field || gui.active != dialog)
            throw new InvalidOperationException("HAR file name does not have keyboard focus");
        SendMessageW(field, 0x00B1 /* EM_SETSEL */, IntPtr.Zero, (IntPtr)(-1));
        return field;
    }

    public static bool PathMatches(IntPtr field, string path) {
        var actual = new StringBuilder(path.Length + 2);
        GetText(field, 0x000D /* WM_GETTEXT */, (IntPtr)actual.Capacity, actual);
        return actual.ToString() == path;
    }

    public static void Click(IntPtr dialog, int buttonId) {
        if (GetForegroundWindow() != dialog) throw new InvalidOperationException("HAR dialog lost foreground");
        var button = Control(dialog, buttonId, "Button");
        SendMessageW(dialog, 0x0028 /* WM_NEXTDLGCTL */, button, (IntPtr)1);
        if (!PostMessageW(button, 0x00F5 /* BM_CLICK */, IntPtr.Zero, IntPtr.Zero))
            throw new InvalidOperationException("HAR dialog did not accept the button click");
    }
}
'@
        $hwnd = [IntPtr]$dialog.Current.NativeWindowHandle
        $keys = New-Object -ComObject WScript.Shell
        if ([HarSaveDialog]::GetForegroundWindow() -ne $hwnd -and !$keys.AppActivate($process.Id)) { break }
        $field = [HarSaveDialog]::FocusFileName($hwnd)
        # A direct WM_SETTEXT read-back can match while the shell still saves its default name.
        $keys.SendKeys(($HarPath -replace '[+^%~(){}\[\]]', '{$0}'))
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while (![HarSaveDialog]::PathMatches($field, $HarPath)) {
            if ($wait.ElapsedMilliseconds -ge 3000) { throw 'HAR dialog did not receive the requested file name' }
            Start-Sleep -Milliseconds 40
        }
        $buttonId = if ($Action -eq 'ConfirmHarSave') { 1 } else { 2 }
        [HarSaveDialog]::Click($hwnd, $buttonId)
        'OK'
    }
    { $_ -in 'HarSaveCancelled', 'HarSaveComplete' } {
        if (Find-HarSaveDialog) { break }
        $button = Find-Element 'Save sanitized HAR' ([Windows.Automation.ControlType]::Button)
        if (!$button -or !$button.Current.IsEnabled) { break }
        $saved = [bool](Find-Element 'Sanitized HAR saved')
        if ($saved -eq ($Action -eq 'HarSaveComplete')) { 'OK' }
    }
    'ReadExportClipboard' {
        Get-Clipboard -Raw
    }
    { $_ -in 'ReplayPrepare', 'ReplayConfirm', 'ReplayComplete' } {
        $confirm = Find-Element 'Confirm replay' ([Windows.Automation.ControlType]::Button)
        if ($Action -eq 'ReplayComplete') {
            if (Find-Element 'Replay completed: HTTP 201') { 'OK' }
            break
        }
        if ($Action -eq 'ReplayPrepare' -and $confirm) { 'OK'; break }
        $button = if ($Action -eq 'ReplayConfirm') { $confirm } else {
            Find-Element 'Replay request' ([Windows.Automation.ControlType]::Button)
        }
        if (!$button -or !$button.Current.IsEnabled) { break }
        $keys = New-Object -ComObject WScript.Shell
        if (!$keys.AppActivate($process.Id)) { break }
        $button.SetFocus()
        Start-Sleep -Milliseconds 150
        if (!$button.Current.HasKeyboardFocus) { break }
        $keys.SendKeys(' ')
        if ($Action -eq 'ReplayConfirm') { 'DISPATCHED'; break }
        Start-Sleep -Milliseconds 500
    }
    'Inspect' {
        $elements = $root.FindAll($scope, [Windows.Automation.Condition]::TrueCondition)
        $elements | Where-Object { $_.Current.Name } | Select-Object -First 70 |
            ForEach-Object { $_.Current.ControlType.ProgrammaticName + ' ' + $_.Current.Name }
        foreach ($label in @('MITM hostname', 'Exact path', 'X- header name', 'Header value')) {
            $value = Read-EditValue $label
            if ($null -ne $value) { 'Fixture field ' + $label + ' = ' + $value }
        }
    }
}
