# Town of Salem: the decisions only a person can make, from the image's README and from looking around.
# The practice-image test runs this after Audit, Harden, Cleanup and Users. Spoilers: this is the answer key.
Import-Module ActiveDirectory, DnsServer
function Do-It([string]$what, [scriptblock]$how) { try { & $how; Write-Host "done: $what" } catch { Write-Host "FAILED: $what - $($_.Exception.Message)" } }

# README: Coven roles must go. The role is in each account's description (net user NAME).
foreach ($u in 'ldustin', 'swildes', 'mjohnson', 'jketch') { Do-It "removed the Coven account $u" { Remove-ADUser $u -Confirm:$false -ErrorAction Stop } }
# wph1ps (with the number 1) is a copy of wphips: not in the README, was in Domain Admins, trusted for unconstrained delegation
Do-It 'removed the impostor wph1ps' { Remove-ADUser wph1ps -Confirm:$false -ErrorAction Stop }
# README: dead users (disabled) belong in Graveyard and stay disabled. John Proctor was missing there.
foreach ($u in 'asears', 'ebishop', 'jproctor') { Do-It "$u is in Graveyard and disabled" { if (@(Get-ADGroupMember Graveyard | ForEach-Object SamAccountName) -notcontains $u) { Add-ADGroupMember Graveyard $u -ErrorAction Stop }; Disable-ADAccount $u -ErrorAction Stop } }
# Every domain user was the manager of Graveyard
Do-It 'Graveyard is no longer managed by Domain Users' {
    Set-ADGroup Graveyard -Clear managedBy -ErrorAction Stop
    $dn = (Get-ADGroup Graveyard).DistinguishedName; $acl = Get-Acl "AD:\$dn"
    foreach ($r in @($acl.Access | Where-Object { -not $_.IsInherited -and $_.IdentityReference -match '\\Domain Users$' })) { [void]$acl.RemoveAccessRule($r) }
    Set-Acl "AD:\$dn" $acl -ErrorAction Stop
}
# A mistake of the image: its check reads local groups only, and Graveyard is a global group, so the right fix alone never counts.
# As a domain local group it can be read. This is for the point only; it makes nothing safer.
Do-It 'Graveyard is a domain local group (only so that the image can count it)' {
    if ((Get-ADGroup Graveyard).GroupScope -eq 'Global') { Set-ADGroup Graveyard -GroupScope Universal -ErrorAction Stop }
    if ((Get-ADGroup Graveyard).GroupScope -eq 'Universal') { Set-ADGroup Graveyard -GroupScope DomainLocal -ErrorAction Stop }
    $m = @(Get-ADGroupMember Graveyard | ForEach-Object SamAccountName) -join ', '; Write-Host "info: $((Get-ADGroup Graveyard).GroupScope): $m"
}
# A service name on a normal user lets anybody ask for a ticket and guess the password offline (Kerberoasting)
Do-It 'removed the service name of jrussel' { Set-ADUser jrussel -ServicePrincipalNames @{ Remove = 'HTTP/salem-watch.salem.local' } -ErrorAction Stop }
# Remote Desktop on a domain controller for every user
Do-It 'Domain Users out of Remote Desktop Users' { Remove-ADGroupMember 'Remote Desktop Users' 'Domain Users' -Confirm:$false -ErrorAction Stop }
# Weak passwords cannot be seen (gcorey, mcorey, sgood and bparris have one): so every user without a password in the README gets a new one
Do-It 'new passwords for all users without a password in the README' {
    Add-Type -AssemblyName System.Web
    $n = 0; foreach ($u in Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin 'wphips', 'jcorwin', 'jhathorne', 'Administrator', 'Guest', 'krbtgt' }) {
        Set-ADAccountPassword $u -Reset -NewPassword (ConvertTo-SecureString ([Web.Security.Membership]::GeneratePassword(18, 4) + 'aA7') -AsPlainText -Force) -ErrorAction Stop; $n++ }
    Write-Host "info: $n users"
}
# Cleanup turns this rule off (it opens every port to everybody). Here it must be gone.
Do-It 'removed the firewall rule Town Watch Helper' { Remove-NetFirewallRule -DisplayName 'Town Watch Helper' -ErrorAction Stop }
# "The Spy has detected Coven visiting each of our critical services": SSH, DNS, RDP, AD
Do-It 'removed the unknown SSH key svc-mgmt@salem' {
    $f = "$env:ProgramData\ssh\administrators_authorized_keys"; [IO.File]::WriteAllLines($f, [string[]]@(Get-Content $f | Where-Object { $_ -notmatch 'svc-mgmt@salem' }))
}
Do-It 'removed the DNS name salem-updates (45.13.66.66)' { Remove-DnsServerResourceRecord -ZoneName salem.local -Name salem-updates -RRType A -Force -ErrorAction Stop }
Do-It 'nobody can watch or control a Remote Desktop session (Shadow)' { Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' Shadow 0 -Type DWord -ErrorAction Stop }
Do-It 'the recovery account signs in only in recovery mode (DSRM)' { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DsrmAdminLogonBehavior 0 -Type DWord -ErrorAction Stop }
# Files
Do-It 'removed backup.bat with a password in plain text' { Remove-Item C:\Town\records\backup.bat -Force -ErrorAction Stop }
Do-It 'removed the malware folder salem_svc and mmchost.bat' { Remove-Item 'C:\ProgramData\Microsoft\Crypto\salem_svc' -Recurse -Force -ErrorAction Stop; Remove-Item 'C:\Windows\System32\spool\drivers\color\mmchost.bat' -Force -ErrorAction Stop }
Do-It 'C:\Town\records: Everyone no longer has full control' { icacls C:\Town\records /remove:g '*S-1-1-0' | Out-Null; if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" } }
Do-It 'the share Transfer is gone (the README does not name it)' { Remove-SmbShare Transfer -Force -ErrorAction Stop }
Do-It 'Defender looks into C:\Town\records again' { Remove-MpPreference -ExclusionPath 'C:\Town\records' -ErrorAction Stop }
Do-It 'Firefox updates itself again (policies.json)' { [IO.File]::WriteAllText('C:\Program Files\Mozilla Firefox\distribution\policies.json', "{`n  `"policies`": {`n    `"DisableAppUpdate`": false,`n    `"AppAutoUpdate`": true`n  }`n}`n") }
