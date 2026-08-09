[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$lock = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "integrations\icspector\lock.json") |
    ConvertFrom-Json
$sourceDir = Join-Path $repoRoot ".tools\icspector\source"
$python = Join-Path $repoRoot ".tools\icspector\venv\Scripts\python.exe"
$driver = Join-Path $sourceDir "src\driver.py"

if (-not (Test-Path -LiteralPath $python -PathType Leaf) -or
    -not (Test-Path -LiteralPath $driver -PathType Leaf)) {
    throw "ICSpector is not installed. Run scripts\setup_icspector.ps1 first."
}

$head = (& git -C $sourceDir rev-parse HEAD).Trim()
if ($head -ne $lock.commit) {
    throw "ICSpector source is not at the reviewed commit $($lock.commit)."
}

& $python $driver @Arguments
exit $LASTEXITCODE
