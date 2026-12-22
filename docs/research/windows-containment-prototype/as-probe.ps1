# Runs one command as the standard user, without elevation, and prints its output.
param([string]$Name, [string]$Command)
$log = "C:\probe\logs\$Name.txt"
.\wc.exe asuser probe (Get-Content C:\probe-pw.txt) C:\probe "C:\probe\wc.exe logged $log cmd /c C:\probe\env.cmd $Command"
Get-Content $log
$t = Get-Content -Raw $log
if ($t -match '(?s)SUMMARY-BEGIN(.*)SUMMARY-END') { $Matches[1] | Add-Content $env:GITHUB_STEP_SUMMARY }
