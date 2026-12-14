$pythonPath = "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"

Set-Location -Path $PSScriptRoot

if (Test-Path $pythonPath) {
    Write-Host "Running tests with Python 3.14..." -ForegroundColor Green
    & $pythonPath -m unittest test_api.py -v
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    Write-Host "Running tests with py launcher..." -ForegroundColor Green
    py -m unittest test_api.py -v
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host "Running tests with python..." -ForegroundColor Green
    python -m unittest test_api.py -v
} else {
    Write-Host "Python executable not found. Please install Python or check path." -ForegroundColor Red
}
