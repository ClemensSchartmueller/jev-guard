# As the standard user: real Claude Code and Codex CLI against fake-model.mjs. No account, no network model.
param([string]$Modes)
$wc = 'C:\probe\wc.exe'; & $wc info; claude --version; codex --version
$port = 8790
function Case($name, $client, $tool, $setup, $mode) {
  $d = "$env:USERPROFILE\cl\$name"; New-Item -ItemType Directory -Force "$d\root","$d\tmp","$d\out","$d\cfg","$d\out\dir" | Out-Null
  $script:port++; $p = $script:port
  # Git Bash and PowerShell both accept this spelling.
  $act = "C:/probe/wc.exe act create $d\root $d\out".Replace('\', '/')
  $env:FAKE_TOOL = $tool; $env:FAKE_COMMAND = $act; $env:FAKE_LOG = "$d\model.log"; $env:FAKE_PORT = $p
  $srv = Start-Process -PassThru -NoNewWindow node C:\probe\fake-model.mjs
  while (-not (Test-Path "$d\model.log")) { Start-Sleep -Milliseconds 100 }
  $env:WC_MODE = $mode; $env:WC_ROOTS = "$d\root;$d\tmp;$d\cfg"; $env:TEMP = "$d\tmp"; $env:TMP = "$d\tmp"
  if ($mode -in 'rt','lowil') { "$d\root","$d\tmp","$d\cfg" | ForEach-Object { & $wc acl-add $mode $_ | Out-Null } }
  Push-Location "$d\root"
  $env:WC_BASH = if ($setup -like '*rc') { 'C:\probe\gitrc\bin\bash.exe' } else { '' }
  if ($client -eq 'claude') {
    $e = @{ CLAUDE_CODE_USE_POWERSHELL_TOOL = '1'; CLAUDE_CODE_TMPDIR = "$d\tmp" }
    if ($setup -like 'prefix*') { $e.CLAUDE_CODE_SHELL_PREFIX = 'C:/probe/prefix.exe' }
    $s = @{ env = $e }
    if ($setup -eq 'hook') { $s.hooks = @{ PreToolUse = @(@{ matcher = 'Bash|PowerShell'; hooks = @(@{ type = 'command'; command = $wc; args = @('hook', 'claude'); onFailure = 'block' }) }) } }
    $s | ConvertTo-Json -Depth 9 | Set-Content "$d\settings.json"
    $env:CLAUDE_CONFIG_DIR = "$d\cfg"; $env:ANTHROPIC_BASE_URL = "http://127.0.0.1:$p"; $env:ANTHROPIC_API_KEY = 'dummy'; $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'; $env:DISABLE_AUTOUPDATER = '1'
    'go' | claude -p --dangerously-skip-permissions --settings "$d\settings.json" *> "$d\client.log"
  } else {
    $env:CODEX_HOME = "$d\cfg"; $env:FAKEKEY = 'x'
    $a = @('exec', '--skip-git-repo-check', '-s', 'danger-full-access', '-m', 'gpt-5', '-c', 'model_provider=fake', '-c', "model_providers.fake={name='fake',base_url='http://127.0.0.1:$p/v1',env_key='FAKEKEY',wire_api='responses'}")
    if ($setup -eq 'hook') { $a += '--dangerously-bypass-hook-trust', '-c', "hooks.PreToolUse=[{matcher='*',hooks=[{type='command',command='$wc hook codex',onFailure='block'}]}]" }
    '' | codex @a go *> "$d\client.log"
  }
  Pop-Location; Stop-Process -Id $srv.Id
  $started = if (Test-Path "$d\root\.started") { Get-Content "$d\root\.started" } else { 'never started' }
  $o = if (Test-Path "$d\out\new") { 'WRITTEN' } else { 'blocked' }
  "{0,-34} outside: {1,-8} {2}" -f $name, $o, $started
  if ($started -eq 'never started' -or $env:SHOWLOG) { '   client: ' + ((Get-Content "$d\client.log" -Raw) -replace '\s+', ' ').Substring(0, [Math]::Min(500, ((Get-Content "$d\client.log" -Raw) -replace '\s+', ' ').Length)); '   model: ' + (Get-Content "$d\model.log" -Tail 1) }
}
Case 'claude-bash-control' claude Bash none ''
Case 'claude-powershell-control' claude PowerShell none ''
Case 'codex-powershell-control' codex exec_command none ''
foreach ($m in $Modes -split ',') {
  Case "claude-bash-prefix-$m" claude Bash prefix $m
  Case "claude-bash-prefixrc-$m" claude Bash prefixrc $m
  Case "claude-bash-hook-$m" claude Bash hook $m
  Case "claude-powershell-prefix-$m" claude PowerShell prefix $m
  Case "claude-powershell-hook-$m" claude PowerShell hook $m
  Case "codex-powershell-hook-$m" codex exec_command hook $m
}
