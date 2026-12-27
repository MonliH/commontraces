# Installs the commontraces cli on Windows. In PowerShell:
#   irm __SITE__/install.ps1 | iex
#
# With uv, it installs commontraces as a uv tool. Without uv, it uses Python
# 3.9+ and installs one file, commontraces.py, plus a `commontraces` command.
# With neither, it installs uv first (https://docs.astral.sh/uv).
# Then it installs the privacy model (about 300 MB) and offers to log you in.
# To leave the model out:
#   & ([scriptblock]::Create((irm __SITE__/install.ps1))) -NoModel
# $env:COMMONTRACES_NO_MODEL = 1 and $env:COMMONTRACES_NO_LOGIN = 1 skip those too.
param([switch]$NoModel)
$ErrorActionPreference = 'Stop'
$Site = if ($env:COMMONTRACES_SITE) { $env:COMMONTRACES_SITE } else { '__SITE__' }
$Wheel = '__WHEEL__'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Test-Python($exe, $pre) {
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { return $null }
    try {
        # The Store's placeholder python.exe fails here, and so does anything older than 3.9.
        $out = & $exe @pre -c "import sys; print(sys.executable if sys.version_info >= (3, 9) else '')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) { return ($out | Select-Object -Last 1).Trim() }
    } catch {}
    return $null
}

$Py = $null
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    foreach ($c in @(@{exe = 'py'; pre = @('-3')}, @{exe = 'python'; pre = @()}, @{exe = 'python3'; pre = @()})) {
        $Py = Test-Python $c.exe $c.pre
        if ($Py) { break }
    }
    if (-not $Py) {
        Write-Host "Python 3.9 or newer isn't installed, so this installs uv to run commontraces (https://docs.astral.sh/uv)."
        Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
        $UvBin = if ($env:XDG_BIN_HOME) { $env:XDG_BIN_HOME } else { Join-Path $HOME '.local\bin' }
        $env:Path = "$UvBin;$env:Path"
        if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
            throw "uv didn't install. Install Python 3.9+ or uv yourself, then run this again."
        }
    }
}

if (-not $Py) {
    Write-Host "Installing commontraces with uv..."
    uv tool install --force --quiet "$Site/dl/$Wheel"
    if ($LASTEXITCODE -ne 0) { throw "uv couldn't install commontraces" }
    $Bin = (uv tool dir --bin).Trim()
} else {
    Write-Host "Installing commontraces for $Py..."
    $Bin = Join-Path $env:LOCALAPPDATA 'commontraces'
    New-Item -ItemType Directory -Force -Path $Bin | Out-Null
    $Script = Join-Path $Bin 'commontraces.py'
    Invoke-WebRequest -UseBasicParsing -Uri "$Site/commontraces.py" -OutFile $Script
    # OEM is the code page cmd.exe reads .cmd files in, so a user folder with an accented name still works.
    Set-Content -Encoding OEM -Path (Join-Path $Bin 'commontraces.cmd') -Value "@`"$Py`" `"$Script`" %*"
}

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $UserPath) { $UserPath = '' }
if (-not (($UserPath -split ';') -contains $Bin)) {
    [Environment]::SetEnvironmentVariable('Path', (($UserPath.TrimEnd(';') + ';' + $Bin).TrimStart(';')), 'User')
    Write-Host "Added $Bin to your PATH. New terminals will find commontraces."
}
if (-not (($env:Path -split ';') -contains $Bin)) { $env:Path = "$Bin;$env:Path" }

# From here on, a message on stderr from commontraces isn't a reason to stop.
$ErrorActionPreference = 'Continue'
Write-Host "Installed $(commontraces --version)"
# gitleaks looks for secrets on this machine, after the pattern rules. If this fails, the
# cli fetches it the first time it cleans a session.
commontraces gitleaks install *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "gitleaks (a secret scanner, 8 MB) couldn't be fetched now. The cli tries again when it first cleans a session."
}

# The privacy model reads sessions on this machine. Without it, only the pattern rules run.
if ($NoModel -or $env:COMMONTRACES_NO_MODEL) {
    commontraces model skip *> $null  # or the cli would put it in before the first upload
    Write-Host "Skipped the privacy model. Only the pattern rules will run, and they miss names and addresses."
    Write-Host "To add it later: commontraces model install"
} else {
    Write-Host "Installing the privacy model (about 300 MB, runs on your machine)..."
    Write-Host "To skip the download, rerun with -NoModel: & ([scriptblock]::Create((irm $Site/install.ps1))) -NoModel"
    $Out = commontraces model install 2>&1
    if ($LASTEXITCODE -ne 0) {
        $Out | ForEach-Object { Write-Host "$_" }
        Write-Host "The privacy model install failed. Only the pattern rules will run, and they miss names and addresses."
        Write-Host "Retry with: commontraces model install"
    }
}
$Said = $false
commontraces --site $Site whoami *> $null
if ($LASTEXITCODE -ne 0) {
    if (-not $env:COMMONTRACES_NO_LOGIN) {
        Write-Host ""
        commontraces --site $Site login
        if ($LASTEXITCODE -eq 0) { $Said = $true }
    }
    if ($env:COMMONTRACES_NO_LOGIN) { Write-Host "Log in next:             commontraces login" }
    elseif ($LASTEXITCODE -ne 0) { Write-Host "Login failed. To sign in, run: commontraces login" }
}
# A login that just worked has said what to run next.
if (-not $Said) {
    Write-Host ""
    Write-Host "Share a session:         commontraces"
}
