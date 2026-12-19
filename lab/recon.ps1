$ErrorActionPreference = 'Continue'
Write-Output "=== OS / PS ==="
$PSVersionTable | Format-List | Out-String
[System.Environment]::OSVersion.VersionString

Write-Output "=== IIS sites ==="
Import-Module WebAdministration -ErrorAction SilentlyContinue
if (Get-Command Get-Website -ErrorAction SilentlyContinue) {
    Get-Website | Format-Table Name, State, PhysicalPath, Bindings -AutoSize | Out-String -Width 200
    Get-WebBinding | Format-Table protocol, bindingInformation, sslFlags -AutoSize | Out-String -Width 200
} else {
    Write-Output "WebAdministration module unavailable"
    & "$env:SystemRoot\system32\inetsrv\appcmd.exe" list sites
    & "$env:SystemRoot\system32\inetsrv\appcmd.exe" list bindings
}

Write-Output "=== inetpub tree (depth 3) ==="
Get-ChildItem C:\inetpub -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
    Select-Object FullName, Length | Format-Table -AutoSize | Out-String -Width 250

Write-Output "=== web.config files ==="
Get-ChildItem C:\inetpub -Recurse -Filter web.config -Force -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Output "--- $($_.FullName) ---"; Get-Content $_.FullName -Raw }

Write-Output "=== 8.3 name status ==="
fsutil 8dot3name query C:

Write-Output "=== http.sys parameters ==="
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue |
    Format-List * | Out-String -Width 250

Write-Output "=== http.sys version ==="
(Get-Item C:\Windows\System32\drivers\http.sys).VersionInfo | Format-List FileVersion, ProductVersion, FileDescription | Out-String

Write-Output "=== ssl certs ==="
netsh http show sslcert | Out-String

Write-Output "=== patch level ==="
Get-HotFix | Sort-Object InstalledOn | Format-Table HotFixID, InstalledOn, Description -AutoSize | Out-String

Write-Output "=== firewall profiles ==="
Get-NetFirewallProfile | Format-Table Name, Enabled -AutoSize | Out-String

Write-Output "=== hosts file ==="
Get-Content C:\Windows\System32\drivers\etc\hosts -ErrorAction SilentlyContinue

Write-Output "=== asp.net / .NET ==="
Get-ChildItem C:\Windows\Microsoft.NET\Framework64 -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name
Get-WindowsOptionalFeature -Online -FeatureName IIS-ASP.NET45, IIS-ASPNET45 -ErrorAction SilentlyContinue | Format-Table FeatureName, State | Out-String
& "$env:SystemRoot\system32\inetsrv\appcmd.exe" list modules 2>$null | Select-String -Pattern "AspNet|Managed" | Out-String
