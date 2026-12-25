# Windows PowerShell 5.1. Never run the script body or create WUA/installer objects.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '..\scripts\Update.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
if ($errors) { throw ($errors -join ' ') }
foreach ($name in 'Done-It','Failed-It','Failed-Check','Test-Upgrade','Assert-WuaResult','Invoke-WuaOperation','Invoke-WindowsUpdates','Show-UpdateSummary') {
    $def = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name })
    if ($def.Count -ne 1) { throw "Missing or duplicate function $name" }
    . ([scriptblock]::Create($def[0].Extent.Text))
}

$passed = 0
function Check([bool]$ok, $label) {
    if (-not $ok) { throw "FAIL: $label. $($script:log -join ' ')" }
    $script:passed++
}
function Say($text, $color) { $script:log += $text }
function Yes { $script:allow }
function Get-ItemProperty($LiteralPath) { if ($LiteralPath -like '*\AU') { $script:auPolicy } else { $script:policy } }
function Get-Service($Name, $ErrorAction) { [pscustomobject]@{ StartType = $script:service } }
function Set-Service { $script:writes++; throw 'Unexpected service change' }
function Start-Sleep { $script:clock.Elapsed.TotalMinutes = $script:Minutes }
function New-WuaCallback { 'mock callback' }
function New-Object($ComObject) {
    switch ($ComObject) {
        'Microsoft.Update.SystemInfo' { [pscustomobject]@{ RebootRequired = $false } }
        'Microsoft.Update.Session' { $script:wua }
        'Microsoft.Update.UpdateColl' { return ,([Collections.ArrayList]::new()) }
        default { throw "Unexpected object $ComObject" }
    }
}
function New-Result {
    $r = [pscustomobject]@{ ResultCode = 2; HResult = 0; RebootRequired = $false
        Item = [pscustomobject]@{ ResultCode = 2; HResult = 0; RebootRequired = $false } }
    $r | Add-Member ScriptMethod GetUpdateResult { param($index) if ($index -ne 0) { throw 'Bad index' }; $this.Item }
    $r
}
function New-Offer($title, $hidden = $false) {
    [pscustomobject]@{ Title = $title; Categories = @(); IsHidden = $hidden; MaxDownloadSize = 1MB
        EulaAccepted = $true; IsDownloaded = $true }
}
function New-FakeJob($stage) {
    $script:calls += $stage
    $job = [pscustomobject]@{ IsCompleted = $script:hang -ne $stage }
    $job | Add-Member ScriptMethod RequestAbort { $script:aborts++ }
    $job
}
$wua = [pscustomobject]@{ ClientApplicationID = ''; ServerSelection = 0; AllowSourcePrompts = $true; Updates = $null }
$wua | Add-Member ScriptMethod CreateUpdateSearcher { $this }
$wua | Add-Member ScriptMethod CreateUpdateDownloader { $this }
$wua | Add-Member ScriptMethod CreateUpdateInstaller { $this }
$wua | Add-Member ScriptMethod BeginSearch { $script:filter = $args[0]; New-FakeJob search }
$wua | Add-Member ScriptMethod EndSearch { $script:search }
$wua | Add-Member ScriptMethod BeginDownload { New-FakeJob download }
$wua | Add-Member ScriptMethod EndDownload { $script:download }
$wua | Add-Member ScriptMethod BeginInstall { New-FakeJob install }
$wua | Add-Member ScriptMethod EndInstall { if ($this.Updates[0].Title -eq 'Second fix') { New-Result } else { $script:install } }

$writes = 0
function Reset-Case {
    $script:Minutes = 1
    $script:clock = [pscustomobject]@{ Elapsed = [pscustomobject]@{ TotalMinutes = 0 } }
    $script:log = @(); $script:calls = @(); $script:hang = ''; $script:aborts = 0
    $script:failed = $script:done = $script:old = $script:hiddenCount = $script:unknown = $script:declined = 0
    $script:restart = $script:SkipApps = $script:SkipWindows = $false
    $script:Apply = $script:allow = $true
    $script:policy = @{}; $script:auPolicy = @{}
    $script:service = 'Manual'
    $script:search = [pscustomobject]@{ ResultCode = 2; Warnings = @(); Updates = @((New-Offer 'Security update')) }
    $script:download = New-Result
    $script:install = New-Result
}
function Run-Case {
    Invoke-WindowsUpdates
    $script:status = Show-UpdateSummary
    $script:report = $script:log -join ' '
}
Reset-Case
foreach ($title in 'Windows Server 2025 Datacenter','Windows 11, version 25H2 (26200.6584)','Feature update to Windows 11','Upgrade to Windows 11') {
    Check (Test-Upgrade (New-Offer $title)) $title
}
$category = New-Offer 'Localized name'
$category.Categories = @(@{ CategoryID = '3689BDC8-B205-4AF4-8D4A-A63924C5E9D5' })
Check (Test-Upgrade $category) 'classification overrides title'
foreach ($title in 'Windows Malicious Software Removal Tool','Security Intelligence Update for Microsoft Defender Antivirus','Cumulative Update for Windows 11, version 25H2','Update for Windows Server 2022','Windows Server Update Services','Windows 11, version 25H2 Security Update') {
    Check (-not (Test-Upgrade (New-Offer $title))) $title
}
$Apply = $false; $service = 'Disabled'; Run-Case
Check ($status -eq 1 -and !$calls.Count -and $report -match 'PREVIEW ONLY:.*could not check') 'blocked preview'
Reset-Case
$policy.DoNotConnectToWindowsUpdateInternetLocations = 1; $service = 'Disabled'; Run-Case
Check ($status -eq 1 -and !$calls.Count -and $report -match 'policy .* blocks.*INCOMPLETE:.*unknown') 'policy blocks before service changes'
Check ($report -match 'the policy DoNotConnect\w+ blocks' -and @($log -match 'the service (wuauserv|BITS|UsoSvc) is Disabled').Count -eq 3) 'every reason is named'
Reset-Case
$Apply = $false; $policy.DisableWindowsUpdateAccess = 1; $policy.DoNotConnectToWindowsUpdateInternetLocations = 1; Run-Case
Check ($status -eq 1 -and $report -match 'the policy DisableWindowsUpdateAccess blocks' -and $report -match 'the policy DoNotConnect\w+ blocks') 'the second policy is hidden behind the first'
Reset-Case
$policy.WUServer = 'https://updates.invalid:8531/private-path'; $auPolicy.UseWUServer = 1
$search.Updates = @((New-Offer 'Hidden fix' $true),$category); Run-Case
Check ($wua.ServerSelection -eq 2 -and $report -match 'updates.invalid' -and $report -notmatch 'private-path' -and $auPolicy.UseWUServer -eq 1) 'WSUS policy preserved'
Check ($filter -match 'IsHidden=1' -and $hiddenCount -eq 1 -and $report -notmatch 'up to date' -and $calls.Count -eq 1) 'hidden and upgrade never installed'
Reset-Case
$auPolicy.UseWUServer = 1; $Apply = $false; Run-Case
Check ($report -match 'WSUS .*missing or invalid' -and $calls.Count -eq 1 -and $old -eq 1) 'WSUS flag without address'
Reset-Case
$Apply = $false; $search.Updates = @(); Run-Case
Check (!$status -and $report -match 'Windows is up to date') 'complete empty search'
foreach ($code in 0,1,3,4,5) {
    Reset-Case
    $search.ResultCode = $code; Run-Case
    Check ($status -eq 1 -and $unknown -eq 1 -and $calls.Count -eq 1 -and $report -notmatch 'up to date') "incomplete search $code"
}
Reset-Case
$search.Warnings = @('warning'); $search.Updates = @(); Run-Case
Check ($status -eq 1 -and $report -notmatch 'up to date') 'search warning'
foreach ($stage in 'download','install') {
    foreach ($scope in 'overall','item') {
        foreach ($fault in 'partial','failed','hresult') {
            Reset-Case
            $r = if ($stage -eq 'download') { $download } else { $install }
            if ($scope -eq 'item') { $r = $r.Item }
            switch ($fault) {
                'partial' { $r.ResultCode = 3 }
                'failed' { $r.ResultCode = 4 }
                'hresult' { $r.HResult = -2147467259 }
            }
            $install.Item.RebootRequired = $true
            Run-Case
            Check ($status -eq 1 -and $failed -eq 1 -and !$done -and $report -match "FAILED: .*$stage" -and
                ($fault -ne 'partial' -or $report -match 'succeeded with errors') -and
                ($fault -ne 'hresult' -or $report -match '0x80004005') -and
                (($stage -eq 'install' -and $restart) -or ($stage -eq 'download' -and $calls -notcontains 'install'))) "$stage $scope $fault"
        }
    }
}
Reset-Case
$search.Updates[0].IsDownloaded = $false; Run-Case
Check ($status -eq 1 -and $calls -notcontains 'install') 'download not ready'
Reset-Case
$download.Item = $null; Run-Case
Check ($status -eq 1 -and $report -match 'missing per-update' -and $calls -notcontains 'install') 'missing item detail'
Reset-Case
$install.Item.HResult = 0x00240003; Run-Case
Check ($status -eq 1 -and !$done -and $report -match 'partial') 'WU_S_UPDATE_ERROR'
Reset-Case
$search.Updates += New-Offer 'Second fix'; $install.Item.ResultCode = 3; Run-Case
Check ($status -eq 1 -and $done -eq 1 -and $failed -eq 1 -and $report -match 'done: Second fix') 'mixed results counted separately'
Reset-Case
$download.Item.HResult = 0x00240008; $install.HResult = 0x00240005; Run-Case
Check (!$status -and $done -eq 1 -and $restart) 'already downloaded and restart required'
foreach ($stage in 'search','download','install') {
    Reset-Case
    $hang = $stage; $search.Updates += New-Offer 'Second fix'; Run-Case
    Check ($status -eq 1 -and !$done -and $report -match 'timed out' -and $calls[-1] -eq $stage -and $aborts -eq [int]($stage -ne 'install')) "timeout $stage"
}
Reset-Case
$Minutes = 0; Run-Case
Check ($status -eq 1 -and !$calls.Count) 'no time remaining'
Reset-Case
$allow = $false; Run-Case
Check (!$status -and $declined -eq 1 -and $calls.Count -eq 1) 'decline preserved'
Reset-Case
$install.RebootRequired = $true; Run-Case
Check (!$status -and $restart -and $report -match 'DONE: 1 updated, 0 failed' -and $calls.Count -eq 3) 'successful install'
Reset-Case
$Apply = $false; $SkipApps = $SkipWindows = $true
Check ((Show-UpdateSummary) -eq 0 -and $log[-1] -match 'app checks skipped.*Windows checks skipped') 'explicit skips reported'
Check ($writes -eq 0) 'no service writes'
"PASS mock-update: $passed checks"
