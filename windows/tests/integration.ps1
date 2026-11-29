# Run on a disposable Windows x64 machine from an elevated interactive session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Build,
    [string[]] $FixtureAddresses = @(),
    [Guid] $DohAdapter = [Guid]::Empty,
    [string] $UpgradePackage,
    [switch] $KeepInstalled
)
$ErrorActionPreference = 'Stop'
$Build = (Resolve-Path $Build).Path
$package = Join-Path $Build 'Ferry.exe'
$probe = Join-Path $Build 'tests\probe.exe'
$fixture = Join-Path $Build 'tests\fixture.exe'
$installed = Join-Path $env:ProgramFiles 'Ferry\Ferry.exe'
$name = 'Ferry.Service'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    throw 'Use a disposable machine without a Ferry.Service installation.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run these integration tests from an elevated desktop terminal.'
}

function Assert($Condition, $Message) {
    if (!$Condition) { throw $Message }
}
function RunSetup($File, $Arguments) {
    $process = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru
    Assert ($process.WaitForExit(45000)) 'Setup timed out. Inspect the desktop for a setup error dialog.'
    Assert ($process.ExitCode -eq 0) "Setup returned $($process.ExitCode)."
}
function InvokeProbe {
    $output = & $probe @args
    Assert ($LASTEXITCODE -eq 0) "Probe failed for $args."
    $output | ConvertFrom-Json
}
function RunFixture($File, $Address, $Requests) {
    $output = & $File client $Address $Requests
    Assert ($LASTEXITCODE -eq 0) "Fixture connection failed for $Address."
    $output | ConvertFrom-Json
}
function GetDnsSnapshot($Index) {
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $Index |
        Sort-Object AddressFamily | Select-Object AddressFamily, ServerAddresses)
    $mode = @(foreach ($family in 'ipv4','ipv6') {
        & netsh interface $family show dnsservers "name=$Index"
        Assert ($LASTEXITCODE -eq 0) "Couldn't inspect $family assignment."
    })
    ConvertTo-Json -Depth 5 -Compress -InputObject @{ resolvers = $dns; assignment = $mode }
}

$lab = Join-Path $env:TEMP ('Ferry-test-' + [Guid]::NewGuid().ToString('N'))
$enabledDir = New-Item -ItemType Directory -Path (Join-Path $lab 'enabled') -Force
$otherDir = New-Item -ItemType Directory -Path (Join-Path $lab 'other') -Force
$selected = Join-Path $enabledDir.FullName 'fixture.exe'
$unselected = Join-Path $otherDir.FullName 'fixture.exe'
Copy-Item $fixture $selected
Copy-Item $fixture $unselected

try {
    $start = [Diagnostics.Stopwatch]::StartNew()
    RunSetup $package "--install $($identity.User.Value)"
    $initial = InvokeProbe status
    $start.Stop()
    Assert ($initial.engine -eq 1) "Engine inactive. Windows error $($initial.engineError)."
    Assert ($initial.rules -eq 3 -and $initial.doh -eq 0) 'Unexpected installation defaults.'
    Write-Host "Install to service status: $($start.ElapsedMilliseconds) ms"

    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $process = Get-Process -Id $service.ProcessId
    $idleCpu = $process.TotalProcessorTime
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds 5
    $process.Refresh()
    $cpu = [Math]::Round(100 * ($process.TotalProcessorTime - $idleCpu).TotalSeconds / $watch.Elapsed.TotalSeconds, 3)
    Write-Host "Service without GUI: $($process.WorkingSet64) bytes working set, $cpu% of one CPU"

    $off = InvokeProbe off
    Assert ($off.engine -eq 0) 'Master toggle failed.'
    foreach ($address in $FixtureAddresses) {
        $baseline = RunFixture $selected $address 100
        $baseline | Add-Member NoteProperty endpoint $address
        $baseline | Add-Member NoteProperty phase disabled
        $baseline | ConvertTo-Json -Compress
    }
    $added = InvokeProbe add $selected
    Assert ($added.rules -eq 4) 'Adding exact rule failed.'
    $null = InvokeProbe on

    foreach ($address in $FixtureAddresses) {
        $before = InvokeProbe status
        $other = RunFixture $unselected $address 100
        $middle = InvokeProbe status
        Assert ($middle.split -eq $before.split) 'Same-name executable in another directory was modified.'
        $reinjected = $middle.captured -gt $before.captured -and $middle.unmodified -gt $before.unmodified
        Assert $reinjected 'Unlisted fixture candidates were not observed and reinjected.'
        $target = RunFixture $selected $address 100
        $after = InvokeProbe status
        Assert ($after.split -gt $middle.split) 'No selected fixture request was split.'
        Assert ($after.sendErrors -eq $before.sendErrors) 'Packet reinjection failed.'
        $ownerQueries = $after.ownerQueries - $middle.ownerQueries
        Assert ($ownerQueries -gt 0) 'Expected a live TCP ownership lookup.'
        [pscustomobject]@{
            Address = $address
            UnselectedMeanMs = $other.meanMs
            SelectedMeanMs = $target.meanMs
            SelectedSplits = $after.split - $middle.split
            OwnerMeanUs = 1e6 * ($after.ownerTicks - $middle.ownerTicks) / $after.qpcFrequency / $ownerQueries
        } | ConvertTo-Json -Compress
    }
    RunSetup $package "--install $($identity.User.Value)"
    $repaired = InvokeProbe status
    Assert ($repaired.engine -eq 1 -and $repaired.rules -eq 4) 'Repair failed to preserve settings.'
    if ($UpgradePackage) {
        RunSetup (Resolve-Path $UpgradePackage).Path "--install $($identity.User.Value)"
        $upgraded = InvokeProbe status
        Assert ($upgraded.engine -eq 1 -and $upgraded.rules -eq 4) 'Upgrade failed to preserve settings.'
    }
    $removed = InvokeProbe remove $selected
    Assert ($removed.rules -eq 3) 'Removing exact rule failed.'

    if ($DohAdapter -ne [Guid]::Empty) {
        $adapter = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $DohAdapter } | Select-Object -First 1
        Assert ($null -ne $adapter -and $adapter.Status -eq 'Up') 'Use a connected lab adapter.'
        $beforeDns = GetDnsSnapshot $adapter.ifIndex
        try {
            $changed = InvokeProbe dns-on "{$DohAdapter}"
            Assert ($changed.doh -eq 1 -and $changed.dnsVerified -eq 1) 'Native DoH did not verify.'
            $ipv4 = @(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses
            $ipv6 = @(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6).ServerAddresses
            Assert (($ipv4 -join ',') -eq '1.1.1.1,1.0.0.1') 'Unexpected IPv4 resolvers.'
            Assert (($ipv6 -join ',') -eq '2606:4700:4700::1111,2606:4700:4700::1001') 'Unexpected IPv6 resolvers.'
        } finally {
            $restored = InvokeProbe dns-off
            Assert ($restored.dnsPending -eq 0) 'DNS journal still requires restoration.'
            Assert ((GetDnsSnapshot $adapter.ifIndex) -eq $beforeDns) 'Original DNS settings were not restored.'
        }
    }
    Stop-Service -Name $name
    Start-Service -Name $name
    $restarted = InvokeProbe status
    Assert ($restarted.engine -eq 1) 'Engine did not come back after service restart.'
} finally {
    if (!$KeepInstalled -and (Test-Path $installed)) {
        RunSetup $installed '--uninstall'
        $remaining = Get-Service -Name $name -ErrorAction SilentlyContinue
        Assert ($null -eq $remaining) 'The Ferry service still exists.'
    }
    Remove-Item -LiteralPath $lab -Recurse -Force
}
