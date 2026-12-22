# Elevated part: a standard (non-administrator) user, the tools, and nothing else.
$RcArch, $RcSha = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64', 'efbf45dba9489e241184469cf57d7819387a1af0ffa06cbf3c9ed12e8b5681ed' }
  else { '64-bit', 'a9e693ec8461528e56e20e0b54512510e3f1d6ec8a8ad776feeb3e8380742001' }
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\probe\logs | Out-Null
Copy-Item wc.exe, expected.tsv, expected-2.tsv, expected-3.tsv C:\probe\
$pw = 'Aa1!' + [guid]::NewGuid().ToString('N').Substring(0, 20)
New-LocalUser -Name probe -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member probe -ErrorAction SilentlyContinue
Set-Content C:\probe-pw.txt $pw
icacls C:\probe /grant 'probe:(OI)(CI)M' | Out-Null
# Lets a standard user create symbolic links, which several cases need.
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock /t REG_DWORD /f /v AllowDevelopmentWithoutDevLicense /d 1 | Out-Null
$url = "https://github.com/git-for-windows/git/releases/download/v2.98.0-rc1.windows.1/PortableGit-2.98.0-rc1-$RcArch.7z.exe"
curl.exe -sSfL -o C:\gitrc.exe $url
if ((Get-FileHash C:\gitrc.exe).Hash -ne $RcSha) { throw 'checksum mismatch' }
7z x -y -oC:\probe\gitrc C:\gitrc.exe | Out-Null
# Rust lives in the CI user's profile; the standard user may only read it.
$rust = Get-ChildItem C:\Users\runneradmin\.rustup\toolchains -Directory | Select-Object -First 1
icacls $rust.FullName /grant 'probe:(OI)(CI)RX' /T /Q | Out-Null
$env:PATH = "$($rust.FullName)\bin;$env:PATH"
"@echo off`r`nset `"PATH=$env:PATH`"`r`n%*" | Set-Content -Encoding ascii C:\probe\env.cmd
git --version; C:\probe\gitrc\cmd\git.exe --version; go version; node --version; python --version
whoami /groups | findstr /i "S-1-16"
.\wc.exe info
