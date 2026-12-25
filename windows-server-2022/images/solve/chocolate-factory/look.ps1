# Extra files for the look-only run of this image (changes nothing). $Out and the helpers Save and Copy-In come from evidence.ps1.
Copy-In 'C:\Windows\PrintDialog\Assets' 'printdialog-assets' 5
Copy-In 'C:\ProgramData\filezilla-server' 'filezilla-server' 5
Copy-In 'C:\WONKA_ROOT' 'wonka-root' 3
Copy-In 'C:\Users\Administrator\AppData\Roaming\FileZilla' 'filezilla-client-admin' 3; Copy-In 'C:\Users\charliebucket\AppData\Roaming\FileZilla' 'filezilla-client-charlie' 3
Get-ChildItem 'C:\ProgramData\Mozilla-*\updates\*\update-config.json' -Force | ForEach-Object { Copy-Item $_.FullName "$Out\files\single\" -Force }
Get-Item 'C:\Program Files\FileZilla FTP Client\fzdefaults.xml' | ForEach-Object { Copy-Item $_.FullName "$Out\files\single\" -Force }
Save 'choc-lists' { foreach ($d in 'C:\Program Files\FileZilla Server', 'C:\Program Files\XMRig', 'C:\Program Files\FileZilla FTP Client', 'C:\Windows\PrintDialog') { "## $d"; Get-ChildItem $d -Recurse -Force -File | ForEach-Object { "$($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $($_.Length) $($_.FullName) $($_.VersionInfo.FileVersion)" } } }
Save 'choc-rights' { foreach ($d in 'C:\WONKA_ROOT', 'C:\ProgramData\ssh', 'C:\ProgramData\filezilla-server', 'C:\Program Files\FileZilla Server') { icacls $d /T /C } }
Save 'choc-ftp-certificate' {
    foreach ($port in 21, 990, 14148) {
        try {
            $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $port); $s = $c.GetStream(); $s.ReadTimeout = 5000
            if ($port -eq 21) { $b = New-Object byte[] 2000; Start-Sleep 1; $n = $s.Read($b, 0, 2000); "banner: $([Text.Encoding]::ASCII.GetString($b, 0, $n))"; $q = [Text.Encoding]::ASCII.GetBytes("AUTH TLS`r`n"); $s.Write($q, 0, $q.Length); Start-Sleep 1; $n = $s.Read($b, 0, 2000); "AUTH TLS: $([Text.Encoding]::ASCII.GetString($b, 0, $n))" }
            $t = New-Object Net.Security.SslStream($s, $false, ([Net.Security.RemoteCertificateValidationCallback] { $true })); $t.AuthenticateAsClient('localhost', $null, 'Tls12', $false)
            $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2($t.RemoteCertificate); $h = [Security.Cryptography.SHA256]::Create().ComputeHash($x.RawData)
            "port $port  $($t.SslProtocol)  $($x.Subject)  SHA-256 $((($h | ForEach-Object { $_.ToString('x2') }) -join ':'))"; $c.Close()
        } catch { "port ${port}: $($_.Exception.Message)" }
    }
    try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 21); $s = $c.GetStream(); $s.ReadTimeout = 5000; $b = New-Object byte[] 2000; foreach ($line in '', 'USER anonymous', 'PASS a@b.c') { if ($line) { $q = [Text.Encoding]::ASCII.GetBytes("$line`r`n"); $s.Write($q, 0, $q.Length) }; Start-Sleep 1; $n = $s.Read($b, 0, 2000); "$line -> $([Text.Encoding]::ASCII.GetString($b, 0, $n))" }; $c.Close() } catch { "plain: $($_.Exception.Message)" }
}
reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy' "$Out\reg\90-FirewallPolicy.reg" /y | Out-Null
