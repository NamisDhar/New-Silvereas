Set-Location -Path $PSScriptRoot

$pythonCandidates = @(
    "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe",
    "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"
)

$foundPython = $pythonCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($foundPython) {
    Write-Host "Starting SilverEase Backend with Python 3.14..." -ForegroundColor Green
    & $foundPython app.py
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    Write-Host "Starting SilverEase Backend with py launcher..." -ForegroundColor Green
    py app.py
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host "Starting SilverEase Backend with python..." -ForegroundColor Green
    python app.py
} else {
    Write-Host "Python executable not found. Please install Python or specify path." -ForegroundColor Red
}
