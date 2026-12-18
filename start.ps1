#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('CoreDC')]
    [string] $Addon,
    [switch] $Kerberos,
    [switch] $Prepare,
    [switch] $Check,
    [switch] $Local
)

# Native commands use their exit codes, including for probes with expected failures.
$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false

function Get-WslExecutable {
    $windowsDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    if (-not $windowsDirectory) { return }

    foreach ($systemDirectory in @('Sysnative', 'System32')) {
        $candidate = Join-Path (Join-Path $windowsDirectory $systemDirectory) 'wsl.exe'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
}

function Test-DebianRegistered {
    $names = & $wsl --list --quiet 2>$null
    if ($LASTEXITCODE -ne 0) {
        # WSL can return an error for an empty list. Check the current user's
        # registrations before assuming there is no distro.
        $registrations = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
        if ((Test-Path -LiteralPath $registrations -ErrorAction Stop) -and
            (Get-ChildItem -LiteralPath $registrations -ErrorAction Stop)) {
            throw 'Die registrierten WSL-Distributionen konnten nicht abgefragt werden. Bitte wsl --list --verbose pruefen.'
        }
        return $false
    }

    foreach ($name in $names) {
        # Some Windows versions emit UTF-16 for this query without a BOM.
        if ($name.Replace([string][char]0, '').Trim([char[]]@(0xFEFF, 13, 32, 9)) -eq 'Debian') {
            return $true
        }
    }
    return $false
}

function Initialize-Debian {
    & $wsl --install --distribution Debian --no-launch
    if ($LASTEXITCODE -ne 0) {
        throw 'Debian konnte nicht installiert werden. WSL-Status und den Zugriff auf die Debian-Installationsquelle pruefen.'
    }

    Write-Information 'Jetzt Debian zum ersten Mal starten. Einen Linux-Benutzer und sein Passwort anlegen.' -InformationAction Continue
    Write-Information 'Sobald die Debian-Shell bereit ist, mit exit zu diesem Starter zurueckkehren.' -InformationAction Continue
    # Older Store packages need the Debian launcher for the first registration.
    $debianLauncher = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\debian.exe'
    if (-not (Test-DebianRegistered) -and (Test-Path -LiteralPath $debianLauncher -PathType Leaf)) {
        & $debianLauncher
    }
    else {
        & $wsl --distribution Debian
    }
    if ($LASTEXITCODE -ne 0) {
        throw 'Debian-Ersteinrichtung nicht abgeschlossen. Debian im Startmenue oeffnen, Benutzer anlegen und den Starter erneut ausfuehren.'
    }

    $uid = & $wsl --distribution Debian --exec /usr/bin/id -u
    if ($LASTEXITCODE -ne 0 -or $uid -isnot [string] -or $uid -notmatch '^[1-9][0-9]*$') {
        throw 'Debian hat noch keinen regulaeren Standardbenutzer. Die Ersteinrichtung ueber Debian im Startmenue abschliessen.'
    }
}

function Initialize-DebianPackageSet {
    $packages = @('ca-certificates', 'git', 'python3', 'python3-venv', 'openssh-client', 'rsync', 'jq')
    if ($Kerberos) {
        $packages += @('build-essential', 'python3-dev', 'libkrb5-dev', 'krb5-user')
    }
    $missing = @(
        foreach ($package in $packages) {
            $status = & $wsl --distribution Debian --exec /usr/bin/dpkg-query -W '-f=${db:Status-Status}' -- $package 2>$null
            if ($LASTEXITCODE -ne 0 -or $status -ne 'installed') { $package }
        }
    )
    if ($missing.Count -eq 0) { return }

    Write-Information "Fehlende Debian-Pakete: $($missing -join ', ')" -InformationAction Continue
    $aptCommand = @('--distribution', 'Debian', '--user', 'root', '--exec', '/usr/bin/env',
        'DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'LC_ALL=C', '/usr/bin/apt-get')
    & $wsl @aptCommand -o APT::Update::Error-Mode=any update
    if ($LASTEXITCODE -ne 0) {
        throw 'APT-Paketlisten konnten nicht aktualisiert werden. Netzwerk und Debian-Paketquellen pruefen.'
    }

    $aptArguments = @('--no-install-recommends', '--no-upgrade', '--no-remove', '--yes', 'install', '--') + $missing
    # --no-upgrade only protects explicitly requested packages, not their dependencies.
    $installPlan = & $wsl @aptCommand --simulate @aptArguments
    if ($LASTEXITCODE -ne 0) {
        throw 'APT konnte die Installation der fehlenden Debian-Pakete nicht vorbereiten.'
    }
    if ($installPlan -match '^Inst \S+ \[[^\]]+\] \(') {
        throw 'Die Installation wuerde bereits installierte Debian-Pakete aendern. APT-Paketstand ausserhalb des Starters pruefen.'
    }

    & $wsl @aptCommand @aptArguments
    if ($LASTEXITCODE -ne 0) {
        throw 'Installation der fehlenden Debian-Pakete fehlgeschlagen. APT-Ausgabe und Debian-Paketquellen pruefen.'
    }
}

try {
    $wsl = Get-WslExecutable
    if (-not $wsl) {
        Write-Information 'Microsoft-Anleitung fuer Windows 11 und aktuelles Windows 10: https://learn.microsoft.com/windows/wsl/install' -InformationAction Continue
        Write-Information 'Mit vorhandenem WinGet alternativ selbst ausfuehren:' -InformationAction Continue
        Write-Information 'winget install --id Microsoft.WSL --exact --source winget' -InformationAction Continue
        Write-Information 'Eine UAC-Abfrage selbst bestaetigen. Falls Windows einen Neustart verlangt, diesen erst nach ausdruecklicher Freigabe manuell ausfuehren.' -InformationAction Continue
        throw 'wsl.exe fehlt. Nach der manuellen Einrichtung start.ps1 erneut aufrufen.'
    }

    & $wsl --status >$null 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Information 'WSL ist nicht betriebsbereit. Die Einrichtung ohne Distribution benoetigt Administratorrechte (UAC).' -InformationAction Continue
        $answer = Read-Host 'Jetzt wsl --install --no-distribution ausfuehren? [j/N]'
        if ($answer -ne 'j') { throw 'WSL-Einrichtung nicht gestartet.' }

        $install = Start-Process -FilePath $wsl -ArgumentList @('--install', '--no-distribution') -Verb RunAs -Wait -PassThru -ErrorAction Stop
        if ($install.ExitCode -notin @(0, 3010)) {
            throw "WSL-Einrichtung fehlgeschlagen (Exitcode $($install.ExitCode)). Windows- und WSL-Updates sowie die Voraussetzungen pruefen."
        }
        Write-Information 'WSL-Einrichtung beendet. Falls Windows einen Neustart verlangt, diesen erst nach ausdruecklicher Freigabe manuell ausfuehren. Danach start.ps1 erneut aufrufen.' -InformationAction Continue
        exit 0
    }

    if (-not (Test-DebianRegistered)) { Initialize-Debian }

    & $wsl --distribution Debian --exec /usr/bin/true
    if ($LASTEXITCODE -ne 0) {
        throw 'Debian kann nicht gestartet werden. WSL-Status pruefen und gegebenenfalls die Debian-Ersteinrichtung abschliessen.'
    }

    $windowsStart = Join-Path $PSScriptRoot 'start.sh'
    # Both calls use exec with argument arrays rather than a shell command string.
    # Linux writes UTF-8, while Windows PowerShell can use an OEM code page.
    $previousEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $linuxStart = & $wsl --distribution Debian --exec /usr/bin/wslpath -a -u $windowsStart
    }
    finally {
        [Console]::OutputEncoding = $previousEncoding
    }
    if ($LASTEXITCODE -ne 0 -or $linuxStart -isnot [string] -or -not $linuxStart.StartsWith('/')) {
        throw 'start.sh ist in Debian nicht erreichbar. Das Repository auf einem von WSL eingebundenen Laufwerk ablegen.'
    }

    Initialize-DebianPackageSet

    $cliArguments = @()
    if ($Addon) { $cliArguments += @('--addon', 'CoreDC') }
    if ($Kerberos) { $cliArguments += '--kerberos' }
    if ($Prepare) { $cliArguments += '--prepare' }
    if ($Check) { $cliArguments += '--check' }
    $distributionArguments = @('--distribution', 'Debian')
    if ($Local) {
        # The local Linux mode requires root and targets the Debian distribution.
        $cliArguments += '--local'
        $distributionArguments += @('--user', 'root')
    }
    & $wsl @distributionArguments --exec /bin/bash -- $linuxStart @cliArguments
    exit $LASTEXITCODE
}
catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
