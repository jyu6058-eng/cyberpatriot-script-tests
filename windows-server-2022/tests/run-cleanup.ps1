# Drives Cleanup.ps1 without a person: a preview, a real run that picks only what plant.ps1 planted, then every command in UNDO.txt.
# After each stage it saves the state of everything Cleanup can change, so verify.ps1 can compare them.
$ErrorActionPreference = 'Continue'
$script = "$PSScriptRoot\..\scripts\Cleanup.ps1"
$desk = [Environment]::GetFolderPath('Desktop')
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$files = "$env:ProgramData\ssh\ci-banner.txt", "$env:ProgramData\filezilla-server\users.xml", "$env:ProgramData\filezilla-server\settings.xml", 'C:\Program Files\XMRigCI\xmrig.exe', 'C:\Program Files (x86)\john-ci-win64\run\john-avx.exe', 'C:\Users\Public\Documents\unimportant.txt', 'C:\Users\Public\Documents\groceries.txt', 'C:\Users\Public\Documents\orders.txt', 'C:\Program Files\CP Fake CCleaner\left-behind.txt', 'C:\Users\Public\nc.exe', 'C:\Users\Public\Music\song.mp3', 'C:\passwords.txt', 'C:\Users\Public\ntds.dit', "$desk\AnyDesk.exe", 'C:\inetpub\wwwroot\phpinfo.php', 'C:\inetpub\wwwroot\shell.aspx',
         "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\update.bat", 'C:\Users\Public\Desktop\Forensics passwords.txt', 'C:\Data\keep.txt', 'C:\Shares\Training\lesson.mp3',
         'C:\ProgramData\cpsvc\run.bat', "$env:windir\System32\rvlkl.exe", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\rvlkl.lnk", 'C:\Users\Public\Downloads\john-1.9.0-jumbo-1-win64.zip', 'C:\Scoring\points_lose.mp3', 'C:\Users\Public\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1'
function Save-State([string]$out) {
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    $L = New-Object System.Collections.Generic.List[string]
    Get-ScheduledTask | Sort-Object TaskPath, TaskName | ForEach-Object { $L.Add("task $($_.TaskPath)$($_.TaskName)") }
    $run = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; $run.GetValueNames() | Sort-Object | ForEach-Object { $L.Add("run $_ = $($run.GetValue($_))") }
    foreach ($n in 'Shell', 'Userinit') { $L.Add("winlogon $n = $((Get-Item $wl).GetValue($n))") }
    Get-SmbShare | Sort-Object Name | ForEach-Object { $s = $_; $L.Add("share $($s.Name) $($s.Path) " + ((Get-SmbShareAccess -Name $s.Name | ForEach-Object { "$($_.AccountName):$($_.AccessControlType):$($_.AccessRight)" } | Sort-Object) -join ',')) }
    foreach ($c in 'CommandLineEventConsumer', '__EventFilter', '__FilterToConsumerBinding') { Get-WmiObject -Namespace root\subscription -Class $c | Where-Object { "$($_.Name) $($_.Consumer)" -notmatch 'SCM Event Log' } | ForEach-Object { $L.Add("wmi $c $($_.Name)$("$($_.Consumer)" -replace '^.*?:', '') $($_.Query)$($_.CommandLineTemplate)") } }
    # BITS is left out: Windows itself switches it between Automatic and Manual as downloads come and go
    Get-CimInstance Win32_Service | Where-Object { $_.Name -ne 'BITS' } | Sort-Object Name | ForEach-Object { $L.Add("service $($_.Name) $($_.StartMode)") }
    foreach ($f in $files) { $L.Add("file $f " + $(if (Test-Path -LiteralPath $f) { (Get-FileHash -LiteralPath $f).Hash } else { 'missing' })) }
    $L.Add("videos $(@(Get-ChildItem C:\Users\Public\Videos -Filter clip*.mp4 -ErrorAction SilentlyContinue).Count)")
    $L.Add("ftp anonymous $((Get-ItemProperty 'IIS:\Sites\CI FTP' -Name ftpServer.security.authentication.anonymousAuthentication.enabled).Value)")
    foreach ($c in 'controlChannelPolicy', 'dataChannelPolicy') { $L.Add("ftp $c $(Get-ItemProperty 'IIS:\Sites\CI FTP' -Name "ftpServer.security.ssl.$c")") }
    $L.Add("ftp logging $((Get-ItemProperty 'IIS:\Sites\CI FTP' -Name ftpServer.logFile.enabled).Value)")
    Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location 'CI FTP' -Filter 'system.ftpServer/security/authorization/add' | ForEach-Object { $L.Add("ftp rule $($_.accessType) $($_.users) $($_.permissions)") }
    foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') { Get-ChildItem $r | Sort-Object PSChildName | ForEach-Object { $L.Add("program $($_.PSChildName) $($_.GetValue('DisplayName',''))") } }
    Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_.Trim() } | Sort-Object | ForEach-Object { $L.Add("hosts $_") }
    Get-NetFirewallRule -Direction Inbound | Where-Object { $_.DisplayName -in 'Town Watch Helper', 'Old Game Server', 'README web 80', 'CI safety: block inbound test ports' } | Sort-Object DisplayName | ForEach-Object { $L.Add("fwrule $($_.DisplayName) $($_.Enabled)") }
    foreach ($p in 'C:\inetpub', 'C:\inetpub\wwwroot', 'C:\inetpub\oldpw') { $L.Add("acl $p $((Get-Item $p).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'))") }
    Get-WebBinding | Where-Object { $_.protocol -eq 'https' } | ForEach-Object { $L.Add("https $($_.bindingInformation)") }
    $L.Add("own certificates $(@(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -like 'CP-Cleanup*' }).Count)")
    if (Test-Path "$env:ProgramData\filezilla-server\users.xml") { Get-Content "$env:ProgramData\filezilla-server\users.xml", "$env:ProgramData\filezilla-server\settings.xml" | Where-Object { $_ -match 'mount_point|tls_mode' } | ForEach-Object { $L.Add("filezilla $($_.Trim())") } }
    if (Test-Path "$env:ProgramData\ssh\sshd_config") { $L.Add("acl sshd_config $((Get-Item "$env:ProgramData\ssh\sshd_config").GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'))") }
    foreach ($f in "$env:ProgramData\ssh\sshd_config", "$env:ProgramData\ssh\administrators_authorized_keys") { if (Test-Path $f) { Get-Content $f | ForEach-Object { $L.Add("ssh $(Split-Path $f -Leaf) $_") } } }
    foreach ($port in 80, 8086) { $L.Add("site $port $(try { (Invoke-WebRequest "http://localhost:$port/" -UseBasicParsing -TimeoutSec 20).StatusCode } catch { $_.Exception.Message })") }
    $L | Set-Content -LiteralPath $out -Encoding UTF8
}
# One real, small MSI program that is on the CI image, to prove a silent MSI uninstall works on real Windows
$msi = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
    Where-Object { $_.GetValue('DisplayName', '') -and $_.GetValue('WindowsInstaller', 0) -eq 1 -and $_.GetValue('SystemComponent', 0) -ne 1 -and -not $_.GetValue('QuietUninstallString', '') -and $_.GetValue('Publisher', '') -notmatch '^(Microsoft|VMware)' -and $_.GetValue('EstimatedSize', 0) -gt 0 } |
    Sort-Object { $_.GetValue('EstimatedSize', 0) } | Select-Object -First 1
$global:CiMsi = if ($msi) { [string]$msi.GetValue('DisplayName') } else { '' }
Set-Content out\cleanup-msi.txt "$($global:CiMsi)|$(if ($msi) { $msi.PSChildName })"
Write-Host "MSI program picked for the uninstall test: $($global:CiMsi)"

$global:CiAsked = 0; $global:CiTried = $false
function global:Read-Host {
    param([string]$Prompt)
    $global:CiAsked++
    $a = ''
    if ($Prompt -like 'Have you answered*') { $a = 'y' }
    elseif ($Prompt -match 'which\? Numbers') {
        if (-not $global:CiTried) { $global:CiTried = $true; $a = '999,x' }   # nonsense must be refused and asked again
        else {
            # $items is Pick's own list (PowerShell looks variables up through the callers)
            $mine = 'PermitUserEnvironment|welcome text|may change .*sshd_config|a whole drive is shared|port 2121 also accepts|XMRigCI|john-ci-win64|HealthScanCI|Public\\Documents\\unimportant\.txt|Public\\Documents\\groceries\.txt|EvilConsumer|KernelReportingCI|SystemPropertiesCI|SynchronizeCI|cpci|aus5\.mozilla|Town Watch Helper|inetpub\\oldpw: |Default Web Site: no HTTPS|PermitRootLogin|svc-mgmt@salem|Public\\Documents\\WindowsPowerShell|CP Fake uTorrent|CP Fake CCleaner|CPLeftover|cpsvc\\run\.bat|rvlkl|john-1\.9|CP Fake Quiet Game|\\nc\.exe|song\.mp3|\\Public\\Videos\\|passwords\.txt|ntds\.dit|AnyDesk\.exe|phpinfo\.php|shell\.aspx|\bUpdater\b|Up\*date|Winlogon Shell|update\.bat|SysCheck|Oxygen|MicrosoftEdgeUpdateTaskUserUA|^(backdoor|ffUx|fakemedic|Spooler) |^Data ->|^Data2: |CI FTP'
            $pick = @()
            for ($i = 0; $i -lt $items.Count; $i++) { if ($items[$i].Text -match $mine -or ($global:CiMsi -and $items[$i].Text.StartsWith("$($global:CiMsi) "))) { $pick += ($i + 1) } }
            $a = $pick -join ','
        }
    }
    elseif ($Prompt -match '\[y/N\]') { $a = 'y' }
    Write-Host "$Prompt -> $a" -ForegroundColor DarkGray
    return $a
}

# IIS, FTP and the Training folder play the part of "the README says keep this"
$keep = 'iis', 'ftp', 'web', 'readme-needs.example.com', 'C:\Shares\Training', 'notaservice'
Save-State out\clean-0-before.txt
& $script -Keep $keep -ScanMinutes 1 6>&1 | Tee-Object -FilePath out\cleanup-preview.txt | Out-Null
Set-Content out\cleanup-preview-asked.txt $global:CiAsked
Save-State out\clean-1-preview.txt
& $script -Apply -Keep $keep -ScanMinutes 5 6>&1 | Tee-Object -FilePath out\cleanup-apply.txt
$cleanupCode = $LASTEXITCODE
Add-Content out\codes.txt "cleanup $cleanupCode"
Save-State out\clean-2-apply.txt
$undo = Get-ChildItem $desk -Filter 'CP-Cleanup-*' -Directory | Sort-Object Name | Select-Object -Last 1 | ForEach-Object { Join-Path $_.FullName 'UNDO.txt' }
$cmds = @(Get-Content -LiteralPath $undo -Encoding UTF8 | Where-Object { $_.Trim() -and $_ -notmatch '^#' })
[array]::Reverse($cmds)   # newest change first
$cmds | ForEach-Object { "> $_"; try { & ([scriptblock]::Create($_)) 2>&1 | Out-String } catch { "UNDO ERROR: $($_.Exception.Message)" } } | Tee-Object -FilePath out\cleanup-undo.txt
Save-State out\clean-3-undo.txt
Copy-Item (Split-Path $undo) out\cleanup-backup -Recurse -Force
