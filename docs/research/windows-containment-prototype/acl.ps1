# As the standard user: what changes on a 100,000-file repo, how long it takes, what is left after uninstall or a kill.
param([string]$Mode)
$wc = 'C:\probe\wc.exe'; $repo = "$env:USERPROFILE\repo"; $s = "$env:USERPROFILE\snap"; New-Item -ItemType Directory -Force $s | Out-Null
& $wc info
& $wc mkrepo $repo 100000
& $wc acl-snap $repo $s\before
if ($Mode -eq 'psec') {
  Set-Location $repo
  Measure-Command { & $wc run -mode psec -root $repo -raw 'cmd /c echo x> d00\e00\written && echo STARTED' | Out-Host } | ForEach-Object { "first command: $($_.TotalSeconds)s" }
  Remove-Item $repo\d00\e00\written
  & $wc acl-snap $repo $s\after; & $wc acl-diff $s\before $s\after
  & $wc latency "$env:USERPROFILE\lat"
  & $wc leak "$env:USERPROFILE\leak" 400
  exit
}
# The entry's own SID is random-looking but fixed per root; find it as whatever the root gained.
$t = Measure-Command { & $wc acl-add $Mode $repo | Out-Host }
$marker = if ($Mode -eq 'lowil') { ';;;LW)' } else { ';;;S-1-5-21-' }
& $wc acl-snap $repo $s\added
if ($Mode -eq 'rt') {
  $root = ((Get-Content $s\added -TotalCount 1) -split "`t")[1]
  $own = [regex]::Matches($root, 'S-1-5-21-[\d-]+') | ForEach-Object Value | Where-Object { (Get-Content $s\before -TotalCount 1) -notmatch $_ } | Select-Object -First 1
  $marker = $own
}
"marker: $marker"
'--- after install'; & $wc acl-diff $s\before $s\added $marker
& $wc acl-remove $Mode $repo
& $wc acl-snap $repo $s\removed
'--- after uninstall, against before'; & $wc acl-diff $s\before $s\removed $marker
$p = Start-Process -PassThru -NoNewWindow $wc "acl-add $Mode $repo"
Start-Sleep -Milliseconds ([int]($t.TotalMilliseconds * 0.4)); "killed while running: $(-not $p.HasExited)"; $p.Kill(); $p.WaitForExit()
& $wc acl-snap $repo $s\killed
'--- install killed at 40%'; & $wc acl-diff $s\removed $s\killed $marker
"root entry present after kill: $(((Get-Content $s\killed -TotalCount 1) -match [regex]::Escape($marker)))"
& $wc acl-remove $Mode $repo
& $wc acl-snap $repo $s\cleaned
'--- uninstall after the kill, against the first uninstall'; & $wc acl-diff $s\removed $s\cleaned $marker
