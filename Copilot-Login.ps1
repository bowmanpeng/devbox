<#
.SYNOPSIS
  Headless sign-in helper for GitHub Copilot CLI (devbox / SSH / WinRM / CI). Never waits for the user.

  1) Checks sign-in with "copilot sessions list --remote" (must authenticate to GitHub).
  2) If not signed in, starts "copilot login --device-code" as a fully detached process,
     returns the device code as soon as it appears, and exits. The detached process keeps
     polling GitHub and stores the token once the code is entered.
  3) Re-running while a code is still valid returns the same code instead of starting a new login.
  4) Any failure returns the error.

  After entering the code, run the script again: it reports AlreadyLoggedIn.

.OUTPUTS
  PSCustomObject (or compact JSON with -Json). Status: AlreadyLoggedIn | DeviceCodePending | Error
  Exit codes: 0 = signed in, 2 = device code issued (user action pending), 1 = error

.EXAMPLE
  .\Get-CopilotLogin.ps1 -Json
  .\Get-CopilotLogin.ps1 -CopilotHost https://contoso.ghe.com
#>
[CmdletBinding()]
param(
    [string]$CopilotHost,                       # GHE.com data-residency host; omit for github.com
    [int]   $CheckTimeoutSeconds = 30,          # max time for the remote sessions check
    [int]   $CodeTimeoutSeconds  = 60,          # max wait for the device code to appear
    [int]   $CodeLifetimeSeconds = 900,         # GitHub device codes expire after 15 min
    [string]$LogDir = (Join-Path ([IO.Path]::GetTempPath()) 'copilot-login'),
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$onWindows = ($env:OS -eq 'Windows_NT')        # works on Windows PowerShell 5.1 and pwsh 7
$ansiRegex = '\x1B\[[0-9;?]*[ -/]*[@-~]'
$stateFile = Join-Path $LogDir 'pending-login.json'

# ---------------------------------------------------------------------------
function Write-Result {
    param([hashtable]$Data, [int]$ExitCode)
    $obj = [pscustomobject]$Data
    switch ($obj.Status) {
        'AlreadyLoggedIn'   { Write-Host "[OK] Copilot CLI is signed in. $($obj.Detail)" -ForegroundColor Green }
        'DeviceCodePending' {
            if ($obj.Reused) { Write-Host '[INFO] Reusing the device code from an earlier run.' }
            Write-Host "[ACTION] Open $($obj.VerificationUri) and enter code: $($obj.UserCode)  (expires $($obj.ExpiresLocal))" -ForegroundColor Yellow
            Write-Host "         Sign-in completes in the background (PID $($obj.LoginPid)). Run this script again to confirm."
        }
        'Error'             { Write-Host "[ERROR] $($obj.Error)" -ForegroundColor Red }
    }
    if ($Json) { $obj | ConvertTo-Json -Compress -Depth 4 } else { $obj }
    exit $ExitCode
}

function Read-CleanText([string]$Path) {
    if (-not (Test-Path $Path)) { return '' }
    $t = Get-Content $Path -Raw -ErrorAction SilentlyContinue
    if (-not $t) { return '' }
    return ($t -replace $ansiRegex, '')
}

function Get-UnixNow { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Resolve-CopilotPath {
    $c = Get-Command copilot.cmd, copilot.exe, copilot -CommandType Application -ErrorAction SilentlyContinue |
         Select-Object -First 1
    if ($c) { $c.Source } else { $null }
}

# ---- Sign-in check (synchronous, bounded) ----------------------------------
function Get-CopilotLoginState {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $out = Join-Path $LogDir "sessions-$stamp.out.log"
    $err = Join-Path $LogDir "sessions-$stamp.err.log"
    $inp = Join-Path $LogDir 'empty.stdin'
    if (-not (Test-Path $inp)) { Set-Content -Path $inp -Value '' -NoNewline }   # EOF: never block on a prompt

    $cliArgs = @('sessions', 'list', '--remote')
    if ($onWindows) { $exe = $env:ComSpec; $argList = @('/d', '/c', 'copilot') + $cliArgs }
    else            { $exe = (Get-Command copilot).Source; $argList = $cliArgs }

    $sp = @{ FilePath = $exe; ArgumentList = $argList; PassThru = $true
             RedirectStandardOutput = $out; RedirectStandardError = $err; RedirectStandardInput = $inp }
    if ($onWindows) { $sp.NoNewWindow = $true }
    $p = Start-Process @sp
    $null = $p.Handle                               # ensures ExitCode is populated on Windows

    if (-not $p.WaitForExit($CheckTimeoutSeconds * 1000)) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        return @{ LoggedIn = $false; Reason = "Remote sessions check timed out after $CheckTimeoutSeconds s." }
    }

    $stdout = Read-CleanText $out
    $stderr = Read-CleanText $err
    # Only scan stderr for auth errors: session names in stdout could legitimately contain "login".
    $authErr = $stderr -match '(?i)not (logged|signed) in|unauthori[sz]ed|authenticat|bad credentials|\b40[13]\b'

    if ($p.ExitCode -eq 0 -and $stdout -match 'RESUME ID' -and -not $authErr) {
        $rows = @(($stdout -split "`r?`n") | Where-Object { $_.Trim() -and $_ -notmatch 'RESUME ID' })
        return @{ LoggedIn = $true
                  Detail   = "Verified against GitHub via 'copilot sessions list --remote' ($($rows.Count) remote session(s))." }
    }
    $msg = ("$stderr $stdout" -replace '\s+', ' ').Trim()
    if (-not $msg) { $msg = '(no output)' }
    return @{ LoggedIn = $false; Reason = "exit $($p.ExitCode); $msg" }
}

# ---- Detached login process --------------------------------------------------
function Start-DetachedLogin {
    param([string]$CopilotPath, [string[]]$CliArgs)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $out = Join-Path $LogDir "login-$stamp.out.log"
    $err = Join-Path $LogDir "login-$stamp.err.log"

    if ($onWindows) {
        # Created through WMI, so it is outside this console and outside any WinRM/SSH job object:
        # it survives this script, the console window and the remote session ending.
        $cmdLine = '"{0}" /d /c ""{1}" {2} > "{3}" 2> "{4}""' -f $env:ComSpec, $CopilotPath, ($CliArgs -join ' '), $out, $err
        $envBlock = [string[]](Get-ChildItem Env: | ForEach-Object { "$($_.Name)=$($_.Value)" })   # carry PATH, tokens, host
        $startup = New-CimInstance -ClassName Win32_ProcessStartup -Namespace root/cimv2 -ClientOnly `
                       -Property @{ ShowWindow = [uint16]0; EnvironmentVariables = $envBlock }
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
                 CommandLine = $cmdLine; CurrentDirectory = $LogDir; ProcessStartupInformation = $startup }
        if ($r.ReturnValue -ne 0) { throw "Could not start detached login (Win32_Process.Create returned $($r.ReturnValue))." }
        $procId = [int]$r.ProcessId
    } else {
        # setsid: new session with no controlling terminal, so logout/SIGHUP does not stop it
        $p = Start-Process -FilePath 'setsid' -ArgumentList (@($CopilotPath) + $CliArgs) `
                 -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
        $procId = $p.Id
    }
    [pscustomobject]@{ Pid = $procId; StartedUnix = (Get-UnixNow); Out = $out; Err = $err }
}

function Test-LoginAlive($s) {
    $p = Get-Process -Id ([int]$s.Pid) -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    try   { return [math]::Abs(([DateTimeOffset]$p.StartTime).ToUnixTimeSeconds() - [long]$s.StartedUnix) -lt 30 }  # guard PID reuse
    catch { return $true }
}

function Stop-LoginTree([int]$Id) {
    if ($onWindows) { try { $null = & taskkill.exe /T /F /PID $Id 2>$null } catch { } }
    else            { Stop-Process -Id $Id -Force -ErrorAction SilentlyContinue }
}

function Read-Pending {
    if (-not (Test-Path $stateFile)) { return $null }
    try { Get-Content $stateFile -Raw | ConvertFrom-Json } catch { $null }
}

function Clear-Pending { Remove-Item $stateFile -Force -ErrorAction SilentlyContinue }

function New-PendingResult($s, [bool]$Reused) {
    @{ Status = 'DeviceCodePending'; UserCode = $s.UserCode; VerificationUri = $s.VerificationUri
       ExpiresLocal = [DateTimeOffset]::FromUnixTimeSeconds([long]$s.ExpiresUnix).LocalDateTime.ToString('yyyy-MM-dd HH:mm:ss')
       LoginPid = [int]$s.Pid; StdOutLog = $s.StdOutLog; StdErrLog = $s.StdErrLog; Reused = $Reused }
}

# ---------------------------------------------------------------------------
try {
    $copilotPath = Resolve-CopilotPath
    if (-not $copilotPath) {
        Write-Result @{ Status = 'Error'; Error = "Copilot CLI ('copilot') not found on PATH." } 1
    }
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

    # Classic PATs are not supported by Copilot CLI and override stored credentials if present
    foreach ($name in 'COPILOT_GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN') {
        $v = [Environment]::GetEnvironmentVariable($name)
        if ($v -and $v.StartsWith('ghp_')) { Write-Warning "$name holds a classic PAT (ghp_), which Copilot CLI does not support." }
    }
    if ($CopilotHost) { $env:COPILOT_GH_HOST = $CopilotHost }   # CLI's default host source, used by both steps

    # ---- 1. Already signed in? ---------------------------------------------
    $state   = Get-CopilotLoginState
    $pending = Read-Pending
    if ($state.LoggedIn) {
        if ($pending) {
            if (Test-LoginAlive $pending) { Stop-LoginTree ([int]$pending.Pid) }
            Clear-Pending
        }
        Write-Result @{ Status = 'AlreadyLoggedIn'; Detail = $state.Detail } 0
    }
    Write-Host "[INFO] Not signed in: $($state.Reason)"

    # ---- 2. Reuse a code from an earlier run if it is still valid ------------
    if ($pending) {
        $alive = Test-LoginAlive $pending
        if ($alive -and "$($pending.Host)" -eq "$CopilotHost" -and (Get-UnixNow) -lt ([long]$pending.ExpiresUnix - 60)) {
            Write-Result (New-PendingResult $pending $true) 2
        }
        if ($alive) { Stop-LoginTree ([int]$pending.Pid) }      # expired or different host
        Clear-Pending
    }

    # ---- 3. Start a detached device-code login and return the code -----------
    $loginArgs = @('login', '--device-code')
    if ($CopilotHost) { $loginArgs += @('--host', $CopilotHost) }
    $login = Start-DetachedLogin -CopilotPath $copilotPath -CliArgs $loginArgs

    $deadline = (Get-Date).AddSeconds($CodeTimeoutSeconds)
    $code = $null; $uri = $null; $text = ''
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        $text = (Read-CleanText $login.Out) + "`n" + (Read-CleanText $login.Err)

        if ($text -match 'Signed in successfully') {
            Write-Result @{ Status = 'AlreadyLoggedIn'; Detail = ($text.Trim() -split "`r?`n")[-1] } 0
        }
        if ($text -match '\b(?<code>[A-Z0-9]{4}-[A-Z0-9]{4})\b') {
            $code = $Matches.code
            $uri  = if ($text -match '(?<uri>https://[^\s]+/login/device)') { $Matches.uri } else { 'https://github.com/login/device' }
            break
        }
        if (-not (Get-Process -Id $login.Pid -ErrorAction SilentlyContinue)) { break }   # exited early
    }

    if (-not $code) {
        if (Get-Process -Id $login.Pid -ErrorAction SilentlyContinue) {
            Stop-LoginTree $login.Pid
            $reason = "No device code within $CodeTimeoutSeconds s."
        } else {
            $reason = 'copilot login exited before issuing a device code.'
        }
        Write-Result @{ Status = 'Error'; Error = $reason; Output = $text.Trim()
                        StdOutLog = $login.Out; StdErrLog = $login.Err } 1
    }

    $saved = [pscustomobject]@{
        Pid = $login.Pid; StartedUnix = $login.StartedUnix; ExpiresUnix = (Get-UnixNow) + $CodeLifetimeSeconds
        UserCode = $code; VerificationUri = $uri; Host = "$CopilotHost"
        StdOutLog = $login.Out; StdErrLog = $login.Err }
    $saved | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8

    Write-Result (New-PendingResult $saved $false) 2
}
catch {
    Write-Result @{ Status = 'Error'; Error = $_.Exception.Message; At = $_.InvocationInfo.PositionMessage } 1
}