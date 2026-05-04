Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$OutputEncoding = [Console]::OutputEncoding

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $repoRoot

function Get-PythonLauncher {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        return @("py", "-3")
    }
    if (Get-Command python -ErrorAction SilentlyContinue) {
        return @("python")
    }
    throw "Python не найден. Установите Python 3.10+ и запустите скрипт снова."
}

$pythonLauncher = Get-PythonLauncher
$venvPython = Join-Path $repoRoot ".venv\\Scripts\\python.exe"

if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host "Создаю виртуальное окружение .venv ..."
    if ($pythonLauncher.Length -gt 1) {
        & $pythonLauncher[0] $pythonLauncher[1..($pythonLauncher.Length - 1)] -m venv .venv
    }
    else {
        & $pythonLauncher[0] -m venv .venv
    }
}

Write-Host "Обновляю pip ..."
& $venvPython -m pip install --upgrade pip

Write-Host "Устанавливаю зависимости ..."
& $venvPython -m pip install -r requirements.txt

if (-not (Get-Command yc -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "ВНИМАНИЕ: yc CLI не найден в PATH."
    Write-Host "Сначала установите Yandex Cloud CLI, затем добавьте аккаунт."
}

Write-Host ""
Write-Host "Установка завершена."
Write-Host "Команда для добавления аккаунта:"
Write-Host "  .\\.venv\\Scripts\\python.exe .\\yandex_cloud_ip_picker.py --add-account"
Write-Host "Команда для запуска:"
Write-Host "  .\\.venv\\Scripts\\python.exe .\\yandex_cloud_ip_picker.py"
Write-Host ""

$answer = Read-Host 'Добавить аккаунт сейчас? [Y/n]'
$normalizedAnswer = $answer.Trim().ToLower()
$yesAnswers = @('y', 'yes')
if ([string]::IsNullOrWhiteSpace($answer) -or $yesAnswers.Contains($normalizedAnswer)) {
    & $venvPython .\yandex_cloud_ip_picker.py --add-account
}
