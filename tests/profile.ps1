param([string]$BuildDirectory = (Join-Path $PSScriptRoot '../dist'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path (Join-Path $BuildDirectory 'OrbitProxy.dll')).Path)
$windowType = $assembly.GetType('OrbitProxy.MainWindow', $true)
$ctor = $windowType.GetConstructor([Reflection.BindingFlags]'Instance,NonPublic', $null, [type[]]@([string]), $null)
$directory = [IO.Directory]::CreateTempSubdirectory('orbit-profile-test-')
$file = Join-Path $directory.FullName 'profile.dat'
function Click-Button($window, $name) {
    $button = $window.FindName($name)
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
    Click-Button $first 'SaveButton'
    if (!(Test-Path -LiteralPath $file)) { throw 'Save did not create a profile' }
    if ([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($file)).Contains('test-only-password')) { throw 'Plaintext credential on disk' }
    $second = $ctor.Invoke([string[]]@($file))
    if ($second.FindName('BypassDomains').IsChecked -or $second.FindName('Kind').SelectedItem.Tag -ne 'HTTP' -or
        $second.FindName('Host').Text -ne 'localhost' -or $second.FindName('Port').Text -ne '3128' -or
        $second.FindName('User').Text -ne 'fixture' -or $second.FindName('Secret').Password -ne 'test-only-password') {
        throw 'Saved fields did not round-trip through the window'
    }
    $second.FindName('Port').Text = '0'
    Click-Button $second 'SaveButton'
    $third = $ctor.Invoke([string[]]@($file))
    if ($third.FindName('Port').Text -ne '3128') { throw 'Invalid edit replaced the saved profile' }
    $read = $windowType.GetMethod('ReadProfile', [Reflection.BindingFlags]'NonPublic,Instance')
    $disabled = $read.Invoke($third, @()).Configuration([Net.IPAddress]::Loopback) | ConvertFrom-Json
    if ('direct' -in $disabled.outbounds.tag -or $disabled.dns.rules.Count) { throw 'Exceptions still active' }
    foreach ($site in @('not a domain', 'https://user:password@example.com/', 'http://127.0.0.1', '*.com')) {
        $third.FindName('SiteInput').Text = $site
        Click-Button $third 'AddSite'
        if ($third.FindName('SiteList').Items.Count) { throw 'Invalid domain accepted' }
    }
    foreach ($site in @('https://EXAMPLE.com:8080/a?x=123', '*.example.com', 'пример.рф')) {
        $third.FindName('SiteInput').Text = $site
        Click-Button $third 'AddSite'
    }
    foreach ($app in @('*.exe', 'a.txt', '..\a.exe')) {
        $third.FindName('AppInput').Text = $app
        Click-Button $third 'AddApp'
        if ($third.FindName('AppList').Items.Count) { throw 'Invalid app accepted' }
    }
    foreach ($app in @('Reader.exe', 'READER.EXE')) {
        $third.FindName('AppInput').Text = $app
        Click-Button $third 'AddApp'
    }
    $path = 'C:\Program Files (x86)\Reader [1]+\View.exe'
    $third.FindName('AppInput').Text = '"' + $path + '"'
    Click-Button $third 'AddApp'
    $third.FindName('AppInput').Text = 'search text must never become a rule'
    Click-Button $third 'SaveExceptions'
    $fourth = $ctor.Invoke([string[]]@($file))
    $saved = $read.Invoke($fourth, @())
    if (($saved.DirectSites -join ',') -cne 'example.com,пример.рф' -or
        ($saved.DirectApps -join ',') -cne "$path,Reader.exe" -or $saved.BypassRussianDomains -or
        $saved.Password -ne 'test-only-password') { throw 'Failed to normalize or save exceptions' }
    $raw = $saved.Configuration([Net.IPAddress]::Loopback)
    $raw | & (Join-Path $BuildDirectory 'engine/sing-box.exe') check -c stdin
    if ($LASTEXITCODE) { throw 'Core rejected custom exceptions' }
    $cfg = $raw | ConvertFrom-Json
    if (($cfg.dns.rules[0].domain_suffix -join ',') -ne 'example.com,xn--e1afmkfd.xn--p1ai' -or
        !$cfg.route.find_process -or $cfg.route.rules[1].process_path_regex.Count -ne 2) { throw 'Wrong custom rules' }
    $fourth.FindName('SiteList').Items.Clear()
    $appsOnly = $read.Invoke($fourth, @()).Configuration([Net.IPAddress]::Loopback) | ConvertFrom-Json
    if ($appsOnly.dns.rules.Count -or 'direct' -notin $appsOnly.outbounds.tag -or
        $appsOnly.route.rules[1].outbound -ne 'direct') { throw 'App-only exclusions failed' }
    Write-Output 'Custom site and application exceptions OK'
    $dispatcher = [Windows.Threading.Dispatcher]::CurrentDispatcher
    $previousContext = [Threading.SynchronizationContext]::Current
    try {
        [Threading.SynchronizationContext]::SetSynchronizationContext([Windows.Threading.DispatcherSynchronizationContext]::new($dispatcher))
        $fourth.FindName('ExceptionsPage').IsSelected = $true
    } finally { [Threading.SynchronizationContext]::SetSynchronizationContext($previousContext) }
    $timeout = [DateTime]::UtcNow.AddSeconds(20)
    while (!$fourth.FindName('RefreshApps').IsEnabled) {
        if ([DateTime]::UtcNow -gt $timeout) { throw 'Application scan timed out' }
        $dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
        Start-Sleep -Milliseconds 20
    }
    $list = $fourth.FindName('AppList')
    $running = @($list.Items | Where-Object { !$_.Excluded })
    if (!$running.Count -or $running.Count -ne @($running.Rule | Sort-Object -Unique).Count) {
        throw 'Running applications missing or duplicated'
    }
    if (!$list.Items[0].Excluded -or !$list.Items[1].Excluded) { throw 'Saved apps should be first' }
    $pick = $running[0]
    $fourth.FindName('AppInput').Text = $pick.Rule.ToUpperInvariant()
    if ($list.Items.Count -ne 1 -or $list.Items[0].Rule -ne $pick.Rule) { throw 'Application search failed' }
    $toggle = $windowType.GetMethod('ToggleApp', [Reflection.BindingFlags]'NonPublic,Instance')
    $button = [Windows.Controls.Button]::new()
    $button.DataContext = $pick
    $toggle.Invoke($fourth, @($button, [Windows.RoutedEventArgs]::new()))
    if (!$list.Items[0].Excluded -or $list.Items[0].Rule -ne $pick.Rule -or
        $read.Invoke($fourth, @()).DirectApps.Count -ne 3) { throw 'App selection failed' }
    $button.DataContext = $list.Items[0]
    $toggle.Invoke($fourth, @($button, [Windows.RoutedEventArgs]::new()))
    if (($read.Invoke($fourth, @()).DirectApps -join ',') -cne "$path,Reader.exe") { throw 'App removal failed' }
    Write-Output "Scan, search, selection and removal OK ($($running.Count) unique programs)"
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
