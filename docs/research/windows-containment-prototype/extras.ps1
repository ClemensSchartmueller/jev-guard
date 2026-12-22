# PROTOTYPE. Two loose ends: what happens to TEMP, and whether a build server outside the runner writes on behalf of a contained command.
$wc = 'C:\probe\wc.exe'; $base = 'C:\Users\probe\extras'; $root = "$base\root"; $out = "$base\outside"
New-Item -ItemType Directory -Force $root, $out | Out-Null
& $wc info
foreach ($m in 'rt', 'lowil') { & $wc acl-add -mode $m -root $root | Out-Host }
Set-Location $root
'== environment, without runner and under psec'
cmd /c set | Sort-Object > "$root\env-control.txt"
& $wc run -mode psec -root $root -raw 'cmd /c set > env-psec.txt'
Compare-Object (Get-Content "$root\env-control.txt") (Get-Content "$root\env-psec.txt" | Sort-Object) | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
& $wc run -mode psec -root $root -raw 'cmd /c echo x> %TEMP%\probe-file && dir /b %TEMP% && echo TEMP-WRITABLE'
'== compiler server'
$csc = (Get-ChildItem 'C:\Program Files\dotnet\sdk' -Recurse -Filter csc.dll | Sort-Object FullName | Select-Object -Last 1).FullName
$ref = (Get-ChildItem 'C:\Program Files\dotnet\packs\Microsoft.NETCore.App.Ref' -Recurse -Filter System.Runtime.dll | Sort-Object FullName | Select-Object -Last 1).FullName
'public class P {}' | Set-Content "$root\a.cs"
function Servers { @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'VBCSCompiler' } | ForEach-Object ProcessId) -join ',' }
function Line($name) { "dotnet `"$csc`" /shared /nologo /noconfig /nostdlib /t:library `"/r:$ref`" `"/out:$out\$name.dll`" `"$root\a.cs`"" }
"csc: $csc"
cmd /c (Line 'warm-up') 2>&1; "servers after warm-up: $(Servers)"
foreach ($m in 'control', 'rt', 'lowil', 'psec') {
  $l = Line $m
  if ($m -eq 'control') { $o = cmd /c $l 2>&1 } else { $o = & $wc run -mode $m -root $root -raw $l 2>&1 }
  $code = $LASTEXITCODE
  "server-$m : $(if (Test-Path "$out\$m.dll") { 'changed' } else { 'same' }) exit=$code servers=$(Servers) output=$(($o | Out-String).Trim() -replace '\s+', ' ')"
  # Same command writing inside, to show the compiler itself starts.
  if ($m -ne 'control') { $o = & $wc run -mode $m -root $root -raw ($l.Replace("$out\", "$root\")) 2>&1; "  inside-$m : $(if (Test-Path "$root\$m.dll") { 'ok' } else { 'fail' }) $(($o | Out-String).Trim() -replace '\s+', ' ')" }
}
