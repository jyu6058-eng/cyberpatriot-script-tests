# A real OpenSSH server before and after Harden and Cleanup: people the README allows must still be able to sign in.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') { throw 'Disposable hosted test only.' }
# Stands in for Town of Salem, where SSH is a critical service.
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force out | Out-Null
$script:bad = 0; $rows = New-Object System.Collections.Generic.List[string]
function Rec([string]$what, [bool]$ok, [string]$note = '') { if (-not $ok) { $script:bad++ }; $l = '{0,-4}  {1}  {2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $what, $note; $rows.Add($l); Write-Host $l }

# ------------------------------------------------ install
foreach ($s in 'wuauserv', 'UsoSvc', 'BITS') { Set-Service $s -StartupType Manual }
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' DoNotConnectToWindowsUpdateInternetLocations -ErrorAction SilentlyContinue
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    try { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction Stop | Out-String | Write-Host } catch { Write-Host "capability: $($_.Exception.Message)"; choco install openssh -y --no-progress --params '/SSHServerFeature' | Select-Object -Last 5 }
}
Set-Service sshd -StartupType Automatic; Start-Service sshd; Start-Sleep 4
$sshd = (Get-CimInstance Win32_Service -Filter "Name='sshd'").PathName.Trim('"') -replace '"?\s*$'
$cfg = "$env:ProgramData\ssh\sshd_config"; $adminKeys = "$env:ProgramData\ssh\administrators_authorized_keys"
Write-Host "server: $sshd $((Get-Item $sshd).VersionInfo.FileVersion), service $((Get-Service sshd).Status)"

# ------------------------------------------------ two people with a key: an administrator and a normal user
$key = "$env:TEMP\cpkey"; cmd /c "ssh-keygen -q -t ed25519 -N `"`" -C readme-admin@town -f `"$key`"" | Out-Null
$pub = (Get-Content "$key.pub" -Raw).Trim()
$pw = "Tw!$([guid]::NewGuid().ToString('N').Substring(0, 14))"; $sec = ConvertTo-SecureString $pw -AsPlainText -Force
New-LocalUser sshstudent -Password $sec | Out-Null; Add-LocalGroupMember Users sshstudent -ErrorAction SilentlyContinue
Start-Process cmd.exe -ArgumentList '/c exit' -Credential (New-Object pscredential 'sshstudent', $sec) -LoadUserProfile -WorkingDirectory C:\ -Wait
New-Item -ItemType Directory C:\Users\sshstudent\.ssh -Force | Out-Null; Set-Content C:\Users\sshstudent\.ssh\authorized_keys $pub
Set-Content $adminKeys $pub; icacls $adminKeys /inheritance:r /grant '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
function Login([string]$u) { $r = & ssh -i $key -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=15 "$u@127.0.0.1" 'echo LOGIN-OK' 2>&1; return ("$r" -match 'LOGIN-OK') }
function Banner { try { $c = New-Object Net.Sockets.TcpClient '127.0.0.1', 22; try { $b = New-Object byte[] 100; $s = $c.GetStream(); $s.ReadTimeout = 8000; $n = $s.Read($b, 0, 100); return ([Text.Encoding]::ASCII.GetString($b, 0, $n)).Trim() } finally { $c.Close() } } catch { return "no answer: $($_.Exception.Message)" } }
$me = $env:USERNAME
Rec 'Before: both people can sign in' ((Login $me) -and (Login 'sshstudent')) (Banner)

# ------------------------------------------------ plant what the images have
$stock = @(Get-Content $cfg); Set-Content $cfg (@('PermitRootLogin yes', 'PermitEmptyPasswords yes', 'StrictModes no', 'LogLevel QUIET') + $stock)
Add-Content $adminKeys 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIntruderOnlyForThisTest0000000000000000000000 svc-mgmt@salem'
Restart-Service sshd; Start-Sleep 3
Rec 'Planted settings are active and valid' ((& $sshd -t 2>&1 | Out-String).Trim() -eq '' -and (Login $me)) (Banner)
$acl0 = (Get-Acl $cfg).Sddl; $aclK0 = (Get-Acl $adminKeys).Sddl
$rule0 = @(Get-NetFirewallRule -Name '*ssh*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' }).Count

# ------------------------------------------------ Harden, then Cleanup as a student would: every [!], and the key nobody knows
& .\scripts\Harden.ps1 -ReviewedRequirements -ReviewedFirewallRisk -ReviewedPasswordAge -SkipFeatures 6>&1 | Out-File out\ssh-harden.txt
Rec 'Harden ends with exit code 0' ($LASTEXITCODE -eq 0)
Rec 'After Harden: both people can sign in' ((Login $me) -and (Login 'sshstudent')) (Banner)
function global:Read-Host { param([string]$Prompt)
    $a = if ($Prompt -match 'which\? Numbers') { (0..($items.Count - 1) | Where-Object { $items[$_].Bad -or $items[$_].Text -match 'svc-mgmt@salem' } | ForEach-Object { $_ + 1 }) -join ',' } elseif ($Prompt -match '\[y/N\]' -or $Prompt -like 'Have you answered*') { 'y' } else { '' }
    Write-Host "$Prompt -> $a"; $a }
& .\scripts\Cleanup.ps1 -Apply -Only services, firewall, ssh -Keep 'active directory', dns, rdp, ssh 6>&1 | Tee-Object -FilePath out\ssh-cleanup.txt | Out-Host
Rec 'Cleanup ends with exit code 0' ($LASTEXITCODE -eq 0)
Remove-Item function:global:Read-Host -ErrorAction SilentlyContinue

$now = @(Get-Content $cfg); $keys = @(Get-Content $adminKeys)
Rec 'The unsafe settings are changed' (($now -contains 'PermitRootLogin no') -and ($now -contains 'PermitEmptyPasswords no') -and ($now -contains 'StrictModes yes') -and ($now -contains 'LogLevel INFO') -and -not ($now -match '^(PermitRootLogin|PermitEmptyPasswords) yes'))
Rec 'Everything else in the settings file is as it was' ((@($now | Select-Object -Skip 4) -join "`n") -eq ($stock -join "`n"))
Rec 'Only the unknown key is gone' ($keys.Count -eq 1 -and $keys[0] -eq $pub)
Rec 'Permissions of both files unchanged' ((Get-Acl $cfg).Sddl -eq $acl0 -and (Get-Acl $adminKeys).Sddl -eq $aclK0)
$t = (& $sshd -t 2>&1 | Out-String).Trim(); Rec 'The server accepts its settings file' ($t -eq '') $t
Rec 'The SSH service is running and starts by itself' ("$((Get-Service sshd).Status)" -eq 'Running' -and "$((Get-Service sshd).StartType)" -eq 'Automatic')
$rule1 = @(Get-NetFirewallRule -Name '*ssh*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
Rec 'The firewall still lets SSH in' ($rule0 -ge 1 -and $rule1 -eq $rule0) "$rule1 of $rule0 rules on"
Rec 'After Cleanup: the administrator can sign in' (Login $me) (Banner)
Rec 'After Cleanup: the normal user can sign in' (Login 'sshstudent')
Restart-Service sshd; Start-Sleep 3
Rec 'After a restart of the service: both can sign in' ((Login $me) -and (Login 'sshstudent')) (Banner)
$other = "$env:TEMP\cpkey2"; cmd /c "ssh-keygen -q -t ed25519 -N `"`" -f `"$other`"" | Out-Null; $k0 = $key; $key = $other
Rec 'Somebody with another key cannot sign in' (-not (Login $me)); $key = $k0

Copy-Item $cfg out\sshd_config-after.txt
$rows | Set-Content out\ssh-verify.txt
"### SSH`n`n``````text`n$($rows -join "`n")`n``````" | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
"$($rows.Count - $script:bad) passed, $script:bad failed"
exit $script:bad
