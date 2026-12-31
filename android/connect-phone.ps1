# 输出可直接传给 adb -s 的设备标识。仅连接已配对的真机，不执行配对或重启 ADB。
[CmdletBinding()]
param(
    [ValidatePattern('^(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$')]
    [string]$Endpoint,
    [string]$AdbPath = 'adb.exe'
)

$ErrorActionPreference = 'Stop'
$cache = Join-Path $env:LOCALAPPDATA 'LiteWarden\adb-phone.json'
$phone = if (Test-Path -LiteralPath $cache) {
    Get-Content -Raw -LiteralPath $cache | ConvertFrom-Json
} else { [pscustomobject]@{} }

function Test-PhoneEndpoint([string]$Address) {
    if ($Address -notmatch '^((?:[0-9]{1,3}\.){3}[0-9]{1,3}):([0-9]{1,5})$') { return $false }
    $port = [int]$Matches[2]
    return [ipaddress]::TryParse($Matches[1], [ref]$null) -and $port -ge 1 -and $port -le 65535
}

function Test-LastAddress([string]$Address) {
    # 无线路由消失时，Windows 默认连接超时可能超过 20 秒。只检查已记录的端口。
    $ip, $port = $Address.Split(':')
    $client = [Net.Sockets.TcpClient]::new()
    try {
        return $client.ConnectAsync($ip, [int]$port).Wait(1800) -and $client.Connected
    } catch { return $false }
    finally { $client.Dispose() }
}

function Get-PhonePeer {
    if (!$phone.peer) { return }
    try {
        $app = Get-Process appQtEasyTier -ErrorAction Stop | Select-Object -First 1
        $cli = Join-Path (Split-Path $app.Path) 'cli-client.exe'
        $info = & $cli collect_network_infos 2>$null | ConvertFrom-Json
        foreach ($instance in $info.instances) {
            $data = [Convert]::FromBase64String($instance.value)
            $net = [Text.Encoding]::UTF8.GetString($data) | ConvertFrom-Json
            foreach ($route in $net.routes) {
                if ($route.hostname -eq $phone.peer -and $route.ipv4_addr) {
                    $bytes = [BitConverter]::GetBytes([uint32]$route.ipv4_addr.address.addr)
                    [array]::Reverse($bytes)
                    $bytes -join '.'
                }
            }
        }
    } catch { Write-Verbose '未获取到 QtEasyTier 路由，继续检查上次连接地址。' }
}

function Get-ConnectedPhone {
    $devices = & $AdbPath devices -l
    if ($LASTEXITCODE) { throw '读取 ADB 设备列表失败。' }
    foreach ($line in $devices) {
        if ($line -notmatch '^(\S+)\s+device\s+.*?model:(\S+)') { continue }
        $id = $Matches[1]
        $model = $Matches[2]
        if ($id -like 'emulator-*' -or ($phone.model -and $model -ne $phone.model)) { continue }
        if ($Endpoint -and $id -ne $Endpoint) { continue }
        $serial = & $AdbPath -s $id shell getprop ro.serialno 2>$null
        if ($LASTEXITCODE -or !$serial -or $serial -eq 'unknown') { continue }
        if ($phone.serial -and $phone.serial -cne $serial) { continue }
        if ((& $AdbPath -s $id shell getprop ro.kernel.qemu 2>$null) -eq '1' -or $LASTEXITCODE) { continue }
        [pscustomobject]@{ id = $id; model = $model; serial = $serial }
    }
}

function Save-ConnectedPhone {
    $found = @(Get-ConnectedPhone)
    if (!$found.Count) { return }
    if (@($found.serial | Sort-Object -Unique).Count -ne 1) {
        throw '有多台真机，首次连接请使用 -Endpoint 指定目标手机。'
    }
    $device = $found[0]
    $address = $phone.endpoint
    if (Test-PhoneEndpoint $device.id) {
        $address = $device.id
    } else {
        $service = $services | Where-Object { $device.id -eq $_.name -or $device.id.StartsWith("$($_.name).") } |
            Select-Object -First 1
        if ($service) { $address = $service.address }
    }
    $record = [ordered]@{ serial = $device.serial; model = $device.model; endpoint = $address; peer = $phone.peer }
    New-Item -ItemType Directory -Force -Path (Split-Path $cache) | Out-Null
    $record | ConvertTo-Json | Set-Content -LiteralPath $cache -Encoding UTF8
    $device.id
}

if ($Endpoint -and !(Test-PhoneEndpoint $Endpoint)) { throw '无线调试地址或端口无效。' }
$services = @(
    foreach ($line in (& $AdbPath mdns services 2>$null)) {
        if ($line -match '^(\S+)\s+_adb-tls-connect\._tcp\.?\s+(\S+)' -and (Test-PhoneEndpoint $Matches[2])) {
            [pscustomobject]@{ name = $Matches[1]; address = $Matches[2] }
        }
    }
)
$connected = Save-ConnectedPhone
if ($connected) { return $connected }

$targets = if ($Endpoint) {
    $Endpoint
} else {
    # mDNS 只使用本机已识别的连接服务，忽略配对端口及其他手机。
    foreach ($service in $services) {
        if (($phone.serial -and $service.name.StartsWith("adb-$($phone.serial)-")) -or
            (!$phone.serial -and $phone.endpoint -and $service.address.Split(':')[0] -eq $phone.endpoint.Split(':')[0])) {
            $service.address
        }
    }
    if (Test-PhoneEndpoint $phone.endpoint) {
        $peers = @(Get-PhonePeer | Sort-Object -Unique)
        if ($peers.Count -eq 1) {
            "$($peers[0]):$($phone.endpoint.Split(':')[1])"
        }
        $phone.endpoint
    }
}
foreach ($address in ($targets | Select-Object -Unique)) {
    Write-Verbose "尝试连接 $address"
    if (!$Endpoint -and $address -notin $services.address -and !(Test-LastAddress $address)) { continue }
    if ((& $AdbPath devices) -match ('^' + [regex]::Escape($address) + '\s+offline\s*$')) {
        & $AdbPath -s $address reconnect 2>&1 | Out-Null
    }
    & $AdbPath connect $address 2>&1 | Out-Null
    # adb connect 有时在失败时也返回 0，以设备状态和身份为准。
    foreach ($delay in 0, 350, 800) {
        if ($delay) { Start-Sleep -Milliseconds $delay }
        $connected = Save-ConnectedPhone
        if ($connected) { return $connected }
    }
}
throw '没有连上目标手机。请确认无线调试和网络已开启。若端口已变且 mDNS 不可用，请用 -Endpoint 指定手机无线调试首页的 IP:端口。'
