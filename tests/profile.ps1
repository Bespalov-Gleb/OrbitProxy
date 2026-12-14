param([string]$BuildDirectory = (Join-Path $PSScriptRoot '../dist'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path (Join-Path $BuildDirectory 'OrbitProxy.dll')).Path)
$windowType = $assembly.GetType('OrbitProxy.MainWindow', $true)
$ctor = $windowType.GetConstructor([Reflection.BindingFlags]'Instance,NonPublic', $null, [type[]]@([string]), $null)
$directory = [IO.Directory]::CreateTempSubdirectory('orbit-profile-test-')
$file = Join-Path $directory.FullName 'profile.dat'
function Save-Fields($window) {
    $button = $window.FindName('SaveButton')
    $button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent, $button))
}
try {
    $profile = [OrbitProxy.Profile]::new('HTTP', 'localhost', 3128, '', '')
    $configure = $profile.GetType().GetMethod('Configuration', [Reflection.BindingFlags]'NonPublic,Instance')
    foreach ($ipv6 in @($false, $true)) {
        $json = $configure.Invoke($profile, [object[]]@([Net.IPAddress]::Loopback, 'test-monitor', $ipv6))
        $tun = ($json | ConvertFrom-Json).inbounds[0]
        if (@($tun.address | Where-Object { $_ -like '*:*' }).Count -ne [int]$ipv6 -or
            '172.28.253.1/30' -notin $tun.address -or !$tun.auto_route -or !$tun.strict_route) {
            throw 'Unexpected TUN address family or routing settings'
        }
        $json | & (Join-Path $BuildDirectory 'engine/sing-box.exe') check -c stdin
        if ($LASTEXITCODE) { throw 'Core rejected TUN configuration' }
    }
    Write-Output 'IPv4-only and dual-stack TUN configuration OK'
    $first = $ctor.Invoke([string[]]@($file))
    if (!$first.FindName('BypassDomains').IsChecked) { throw 'Missing default domain exceptions' }
    $first.FindName('BypassDomains').IsChecked = $false
    $first.FindName('Kind').SelectedIndex = 1
    $first.FindName('Host').Text = 'localhost'
    $first.FindName('Port').Text = '3128'
    $first.FindName('User').Text = 'fixture'
    $first.FindName('Secret').Password = 'test-only-password'
    Save-Fields $first
    if (!(Test-Path -LiteralPath $file)) { throw 'Save did not create a profile' }
    if ([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($file)).Contains('test-only-password')) { throw 'Plaintext credential on disk' }
    $second = $ctor.Invoke([string[]]@($file))
    if ($second.FindName('BypassDomains').IsChecked -or $second.FindName('Kind').SelectedItem.Tag -ne 'HTTP' -or
        $second.FindName('Host').Text -ne 'localhost' -or $second.FindName('Port').Text -ne '3128' -or
        $second.FindName('User').Text -ne 'fixture' -or $second.FindName('Secret').Password -ne 'test-only-password') {
        throw 'Saved fields did not round-trip through the window'
    }
    $second.FindName('Port').Text = '0'
    Save-Fields $second
    $third = $ctor.Invoke([string[]]@($file))
    if ($third.FindName('Port').Text -ne '3128') { throw 'Invalid edit replaced the saved profile' }
    $read = $windowType.GetMethod('ReadProfile', [Reflection.BindingFlags]'NonPublic,Instance')
    $disabled = $read.Invoke($third, @()).Configuration([Net.IPAddress]::Loopback) | ConvertFrom-Json
    if ('direct' -in $disabled.outbounds.tag -or $disabled.dns.rules.Count) { throw 'Exceptions still active' }
    $legacy = '{"Type":"HTTP","Host":"localhost","Port":3128,"User":"","Password":""}'
    $encrypted = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($legacy), $null, 'CurrentUser')
    [IO.File]::WriteAllBytes($file, $encrypted)
    $upgraded = $ctor.Invoke([string[]]@($file))
    if (!$upgraded.FindName('BypassDomains').IsChecked) { throw 'Old profile did not inherit exceptions' }
    Write-Output 'Profile save, encryption, reopen and rejected edit OK'
} finally {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    [IO.Directory]::Delete($directory.FullName)
}
