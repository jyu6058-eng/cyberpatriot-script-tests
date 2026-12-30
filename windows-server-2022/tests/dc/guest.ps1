# Runs inside the test VM as SYSTEM at every start: first makes this Windows Server a domain controller, then runs test.ps1.
$base = 'C:\cptest'; $out = "$base\out"; $state = "$base\stage.txt"
[void](New-Item $out -ItemType Directory -Force)
function Log([string]$t) {
    $l = "[$(Get-Date -Format HH:mm:ss)] $t"; Add-Content "$out\guest.log" $l
    try { $c = New-Object IO.Ports.SerialPort 'COM1', 115200; $c.Open(); $c.WriteLine($l); $c.Close() } catch { }
}
$stage = if (Test-Path $state) { [int](Get-Content $state) } else { 1 }
$os = Get-CimInstance Win32_OperatingSystem
Log "stage $stage, $($os.Caption) build $($os.BuildNumber), product type $($os.ProductType)"
try {
    if ($stage -eq 1) {
        $nic = $null; foreach ($i in 1..30) { $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1; if ($nic) { break }; Start-Sleep 5 }
        Log "network adapter: $($nic.InterfaceDescription)"
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
        Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
        $null = New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
        $r = Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
        Log "AD DS and DNS installed: $($r.Success)"
        Set-Content $state 2
        $pw = ConvertTo-SecureString ('Cp9!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $r = Install-ADDSForest -DomainName cptest.local -DomainNetbiosName CPTEST -InstallDns -SafeModeAdministratorPassword $pw -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        Log "new domain: $($r.Status) $($r.Message)"
        Restart-Computer -Force
    } else {
        # one time only: test.ps1 restarts nothing
        Unregister-ScheduledTask cpdc -Confirm:$false
        $t = Get-Date; $ok = $false
        while (-not $ok -and ((Get-Date) - $t).TotalMinutes -lt 15) { try { $null = Get-ADDomain -ErrorAction Stop; $ok = $true } catch { Start-Sleep 10 } }
        Log "Active Directory ready: $ok after $([int]((Get-Date) - $t).TotalSeconds) s"
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$base\test.ps1" 2>&1 | ForEach-Object { Log "  $_" }
        Log "ALL DONE, $LASTEXITCODE failed"
        Stop-Computer -Force
    }
} catch { Log "STOPPED: $($_.Exception.Message) $($_.ScriptStackTrace)"; Stop-Computer -Force }
