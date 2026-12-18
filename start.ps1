#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('CoreDC')]
    [string] $Addon,
    [switch] $Kerberos,
    [switch] $Prepare,
    [switch] $Check,
    [switch] $Local,
    [ValidateSet('de', 'en')]
    [string] $Lang,
    [ValidateSet('stable', 'staging')]
    [string] $Channel = 'stable',
    [switch] $UnverifiedMain
)

$language = if ($PSBoundParameters.ContainsKey('Lang')) {
    $Lang.ToLowerInvariant()
}
elseif ($env:CONTROLLER_LANG -ieq 'en') {
    'en'
}
else {
    'de'
}

$messages = if ($language -eq 'en') {
    @{
        ChannelConflict = '-Channel and -UnverifiedMain cannot be used together. Choose one.'
        WslListFailed = 'Could not list registered WSL distributions. Check wsl --list --verbose.'
        DebianInstallFailed = 'Could not install Debian. Check WSL status and access to the Debian installation source.'
        OobeStart = 'Start Debian for the first time now. Create a Linux user and choose a password.'
        OobeExit = 'Once the Debian shell is ready, type exit to return to this starter.'
        OobeFailed = 'Debian setup is incomplete. Open Debian from the Start menu, create a user, and run the starter again.'
        NoDefaultUser = 'Debian has no regular default user yet. Complete the setup by opening Debian from the Start menu.'
        MissingPackages = 'Missing Debian packages: {0}'
        AptUpdateFailed = 'Could not update APT package lists. Check your network connection and Debian package sources.'
        AptPlanFailed = 'APT could not prepare installation of the missing Debian packages.'
        AptChangesInstalled = 'Installation would change already installed Debian packages. Review the installed packages outside this starter.'
        AptInstallFailed = 'Could not install the missing Debian packages. Check APT output and the Debian package sources.'
        WslManualGuide = 'Microsoft guide for Windows 11 and current versions of Windows 10: https://learn.microsoft.com/windows/wsl/install'
        WslWingetHint = 'If WinGet is available, you can run this command yourself:'
        WslManualUac = 'Confirm the UAC prompt yourself. If Windows requires a restart, restart manually only after explicit approval.'
        WslMissing = 'wsl.exe is missing. Run start.ps1 again after setting up WSL manually.'
        WslNeedsUac = 'WSL is not ready. Setting it up without a distribution requires administrator privileges (UAC).'
        WslConfirm = 'Run wsl --install --no-distribution now? [y/N]'
        Yes = @('y', 'yes')
        WslNotStarted = 'WSL setup was not started.'
        WslUacFailed = 'Could not start WSL setup with administrator privileges. Confirm the UAC prompt and try again.'
        WslInstallFailed = 'WSL setup failed (exit code {0}). Check Windows and WSL updates and system requirements.'
        WslInstallFinished = 'WSL setup finished. If Windows requires a restart, restart manually only after explicit approval. Then run start.ps1 again.'
        DebianStartFailed = 'Could not start Debian. Check WSL status and complete Debian setup if necessary.'
        StartPathFailed = 'Cannot reach start.sh from Debian. Put the repository on a drive mounted in WSL.'
    }
}
else {
    @{
        ChannelConflict = '-Channel und -UnverifiedMain koennen nicht gemeinsam verwendet werden. Bitte eine Option waehlen.'
        WslListFailed = 'Die registrierten WSL-Distributionen konnten nicht abgefragt werden. Bitte wsl --list --verbose pruefen.'
        DebianInstallFailed = 'Debian konnte nicht installiert werden. WSL-Status und den Zugriff auf die Debian-Installationsquelle pruefen.'
        OobeStart = 'Jetzt Debian zum ersten Mal starten. Einen Linux-Benutzer und sein Passwort anlegen.'
        OobeExit = 'Sobald die Debian-Shell bereit ist, mit exit zu diesem Starter zurueckkehren.'
        OobeFailed = 'Debian-Ersteinrichtung nicht abgeschlossen. Debian im Startmenue oeffnen, Benutzer anlegen und den Starter erneut ausfuehren.'
        NoDefaultUser = 'Debian hat noch keinen regulaeren Standardbenutzer. Die Ersteinrichtung ueber Debian im Startmenue abschliessen.'
        MissingPackages = 'Fehlende Debian-Pakete: {0}'
        AptUpdateFailed = 'APT-Paketlisten konnten nicht aktualisiert werden. Netzwerk und Debian-Paketquellen pruefen.'
        AptPlanFailed = 'APT konnte die Installation der fehlenden Debian-Pakete nicht vorbereiten.'
        AptChangesInstalled = 'Die Installation wuerde bereits installierte Debian-Pakete aendern. APT-Paketstand ausserhalb des Starters pruefen.'
        AptInstallFailed = 'Installation der fehlenden Debian-Pakete fehlgeschlagen. APT-Ausgabe und Debian-Paketquellen pruefen.'
        WslManualGuide = 'Microsoft-Anleitung fuer Windows 11 und aktuelles Windows 10: https://learn.microsoft.com/windows/wsl/install'
        WslWingetHint = 'Mit vorhandenem WinGet alternativ selbst ausfuehren:'
        WslManualUac = 'Eine UAC-Abfrage selbst bestaetigen. Falls Windows einen Neustart verlangt, diesen erst nach ausdruecklicher Freigabe manuell ausfuehren.'
        WslMissing = 'wsl.exe fehlt. Nach der manuellen Einrichtung start.ps1 erneut aufrufen.'
        WslNeedsUac = 'WSL ist nicht betriebsbereit. Die Einrichtung ohne Distribution benoetigt Administratorrechte (UAC).'
        WslConfirm = 'Jetzt wsl --install --no-distribution ausfuehren? [j/N]'
        Yes = @('j', 'ja')
        WslNotStarted = 'WSL-Einrichtung nicht gestartet.'
        WslUacFailed = 'WSL-Einrichtung konnte nicht mit Administratorrechten gestartet werden. Die UAC-Abfrage bestaetigen und erneut versuchen.'
        WslInstallFailed = 'WSL-Einrichtung fehlgeschlagen (Exitcode {0}). Windows- und WSL-Updates sowie die Voraussetzungen pruefen.'
        WslInstallFinished = 'WSL-Einrichtung beendet. Falls Windows einen Neustart verlangt, diesen erst nach ausdruecklicher Freigabe manuell ausfuehren. Danach start.ps1 erneut aufrufen.'
        DebianStartFailed = 'Debian kann nicht gestartet werden. WSL-Status pruefen und gegebenenfalls die Debian-Ersteinrichtung abschliessen.'
        StartPathFailed = 'start.sh ist in Debian nicht erreichbar. Das Repository auf einem von WSL eingebundenen Laufwerk ablegen.'
    }
}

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
            throw $messages.WslListFailed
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
        throw $messages.DebianInstallFailed
    }

    Write-Information $messages.OobeStart -InformationAction Continue
    Write-Information $messages.OobeExit -InformationAction Continue
    # Older Store packages need the Debian launcher for the first registration.
    $debianLauncher = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\debian.exe'
    if (-not (Test-DebianRegistered) -and (Test-Path -LiteralPath $debianLauncher -PathType Leaf)) {
        & $debianLauncher
    }
    else {
        & $wsl --distribution Debian
    }
    if ($LASTEXITCODE -ne 0) {
        throw $messages.OobeFailed
    }

    $uid = & $wsl --distribution Debian --exec /usr/bin/id -u
    if ($LASTEXITCODE -ne 0 -or $uid -isnot [string] -or $uid -notmatch '^[1-9][0-9]*$') {
        throw $messages.NoDefaultUser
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

    Write-Information ($messages.MissingPackages -f ($missing -join ', ')) -InformationAction Continue
    $aptCommand = @('--distribution', 'Debian', '--user', 'root', '--exec', '/usr/bin/env',
        'DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'LC_ALL=C', '/usr/bin/apt-get')
    & $wsl @aptCommand -o APT::Update::Error-Mode=any update
    if ($LASTEXITCODE -ne 0) {
        throw $messages.AptUpdateFailed
    }

    $aptArguments = @('--no-install-recommends', '--no-upgrade', '--no-remove', '--yes', 'install', '--') + $missing
    # --no-upgrade only protects explicitly requested packages, not their dependencies.
    $installPlan = & $wsl @aptCommand --simulate @aptArguments
    if ($LASTEXITCODE -ne 0) {
        throw $messages.AptPlanFailed
    }
    if ($installPlan -match '^Inst \S+ \[[^\]]+\] \(') {
        throw $messages.AptChangesInstalled
    }

    & $wsl @aptCommand @aptArguments
    if ($LASTEXITCODE -ne 0) {
        throw $messages.AptInstallFailed
    }
}

try {
    if ($UnverifiedMain -and $PSBoundParameters.ContainsKey('Channel')) {
        throw $messages.ChannelConflict
    }

    $wsl = Get-WslExecutable
    if (-not $wsl) {
        Write-Information $messages.WslManualGuide -InformationAction Continue
        Write-Information $messages.WslWingetHint -InformationAction Continue
        Write-Information 'winget install --id Microsoft.WSL --exact --source winget' -InformationAction Continue
        Write-Information $messages.WslManualUac -InformationAction Continue
        throw $messages.WslMissing
    }

    & $wsl --status >$null 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Information $messages.WslNeedsUac -InformationAction Continue
        $answer = Read-Host $messages.WslConfirm
        if (([string]$answer).Trim() -notin $messages.Yes) { throw $messages.WslNotStarted }

        try {
            $install = Start-Process -FilePath $wsl -ArgumentList @('--install', '--no-distribution') -Verb RunAs -Wait -PassThru -ErrorAction Stop
        }
        catch {
            throw $messages.WslUacFailed
        }
        if ($install.ExitCode -notin @(0, 3010)) {
            throw ($messages.WslInstallFailed -f $install.ExitCode)
        }
        Write-Information $messages.WslInstallFinished -InformationAction Continue
        exit 0
    }

    if (-not (Test-DebianRegistered)) { Initialize-Debian }

    & $wsl --distribution Debian --exec /usr/bin/true
    if ($LASTEXITCODE -ne 0) {
        throw $messages.DebianStartFailed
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
        throw $messages.StartPathFailed
    }

    Initialize-DebianPackageSet

    $cliArguments = @('--lang', $language)
    if ($UnverifiedMain) {
        $cliArguments += '--unverified-main'
    }
    else {
        $cliArguments += @('--channel', $Channel.ToLowerInvariant())
    }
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
