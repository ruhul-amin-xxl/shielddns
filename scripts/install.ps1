# ShieldDNS installer (Windows PowerShell)
$tag = (Invoke-RestMethod https://api.github.com/repos/ruhul-amin-xxl/shielddns/releases/latest).tag_name
$dir = "$env:LOCALAPPDATA\ShieldDNS"; New-Item -ItemType Directory -Force $dir | Out-Null
Invoke-WebRequest "https://github.com/ruhul-amin-xxl/shielddns/releases/download/$tag/shielddns-$tag-windows-amd64.exe" -OutFile "$dir\shielddns.exe"
Write-Host "Installed ShieldDNS $tag to $dir"
Write-Host "Run: $dir\shielddns.exe init ; $dir\shielddns.exe run"
