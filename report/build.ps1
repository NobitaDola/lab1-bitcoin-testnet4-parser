$ErrorActionPreference = 'Stop'

$projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$buildDir = Join-Path $env:TEMP 'bitcoin_testnet4_report_build'
$imageDir = Join-Path $buildDir 'images'

New-Item -ItemType Directory -Force -Path $imageDir | Out-Null
Copy-Item -LiteralPath (Join-Path $projectDir 'main.tex') -Destination (Join-Path $buildDir 'main.tex') -Force
Copy-Item -Path (Join-Path $projectDir 'images\*') -Destination $imageDir -Force

$xelatexCommand = Get-Command xelatex -ErrorAction SilentlyContinue
if ($null -ne $xelatexCommand) {
    $xelatex = $xelatexCommand.Source
}
elseif (Test-Path -LiteralPath 'E:\texlive\2025\bin\windows\xelatex.exe') {
    $xelatex = 'E:\texlive\2025\bin\windows\xelatex.exe'
}
else {
    throw 'XeLaTeX was not found. Install TeX Live or compile the project on Overleaf.'
}

Push-Location $buildDir
try {
    & $xelatex -interaction=nonstopmode -halt-on-error main.tex
    if ($LASTEXITCODE -ne 0) { throw "First XeLaTeX pass failed: $LASTEXITCODE" }
    & $xelatex -interaction=nonstopmode -halt-on-error main.tex
    if ($LASTEXITCODE -ne 0) { throw "Second XeLaTeX pass failed: $LASTEXITCODE" }
}
finally {
    Pop-Location
}

$output = Join-Path $projectDir 'report.pdf'
$localizedName = 'Bitcoin_Testnet4_' + ([char]0x5B9E) + ([char]0x9A8C) + ([char]0x62A5) + ([char]0x544A) + '.pdf'
$localizedOutput = Join-Path $projectDir $localizedName
Copy-Item -LiteralPath (Join-Path $buildDir 'main.pdf') -Destination $output -Force
Copy-Item -LiteralPath (Join-Path $buildDir 'main.pdf') -Destination $localizedOutput -Force
Write-Host "Build complete: $output"
