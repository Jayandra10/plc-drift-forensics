[CmdletBinding()]
param(
    [string]$PythonPath,
    [switch]$SkipDependencies
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$lockPath = Join-Path $repoRoot "integrations\icspector\lock.json"
$requirementsPath = Join-Path $repoRoot "integrations\icspector\requirements.txt"
$toolRoot = Join-Path $repoRoot ".tools\icspector"
$sourceDir = Join-Path $toolRoot "source"
$venvDir = Join-Path $toolRoot "venv"
$lock = Get-Content -Raw -LiteralPath $lockPath | ConvertFrom-Json

if (-not $PythonPath) {
    $candidate = Join-Path $env:LOCALAPPDATA "Programs\Python\Python310\python.exe"
    if (Test-Path -LiteralPath $candidate) {
        $PythonPath = $candidate
    }
}
if (-not $PythonPath -or -not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
    throw "Python 3.10 was not found. Pass -PythonPath with an explicit Python 3.10 executable."
}

$version = & $PythonPath -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($version -ne $lock.python) {
    throw "ICSpector requires the isolated Python $($lock.python) runtime; found $version."
}

New-Item -ItemType Directory -Path $toolRoot -Force | Out-Null
if (-not (Test-Path -LiteralPath (Join-Path $sourceDir ".git"))) {
    & git clone --filter=blob:none --no-checkout $lock.repository $sourceDir
    if ($LASTEXITCODE -ne 0) { throw "Could not clone Microsoft ICSpector." }
}

$origin = (& git -C $sourceDir remote get-url origin).Trim()
if ($origin -ne $lock.repository) {
    throw "Unexpected ICSpector origin: $origin"
}
& git -C $sourceDir fetch --depth 1 origin $lock.commit
if ($LASTEXITCODE -ne 0) { throw "Could not fetch pinned ICSpector commit." }
& git -C $sourceDir checkout --detach $lock.commit
if ($LASTEXITCODE -ne 0) { throw "Could not check out pinned ICSpector commit." }
$head = (& git -C $sourceDir rev-parse HEAD).Trim()
if ($head -ne $lock.commit) {
    throw "ICSpector pin verification failed: expected $($lock.commit), found $head."
}

if (-not (Test-Path -LiteralPath (Join-Path $venvDir "Scripts\python.exe"))) {
    & $PythonPath -m venv $venvDir
    if ($LASTEXITCODE -ne 0) { throw "Could not create the ICSpector virtual environment." }
}

$venvPython = Join-Path $venvDir "Scripts\python.exe"
if (-not $SkipDependencies) {
    & $venvPython -m pip install --disable-pip-version-check "pip==23.0.1" "setuptools==67.6.1" "wheel==0.40.0"
    if ($LASTEXITCODE -ne 0) { throw "Could not prepare the pinned Python packaging tools." }
    & $venvPython -m pip install --disable-pip-version-check -r $requirementsPath
    if ($LASTEXITCODE -ne 0) {
        throw "ICSpector dependencies failed to install."
    }
    & $venvPython -c "import netifaces; assert isinstance(netifaces.interfaces(), list)"
    if ($LASTEXITCODE -ne 0) { throw "The pinned netifaces compatibility API check failed." }
}

Write-Output "ICSpector source: $sourceDir"
Write-Output "ICSpector commit: $head"
Write-Output "ICSpector Python: $venvPython"
