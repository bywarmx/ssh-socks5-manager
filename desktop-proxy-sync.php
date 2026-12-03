<?php

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}

require __DIR__ . '/lib.php';

$shouldQuit = false;
if (function_exists('pcntl_async_signals')) {
    pcntl_async_signals(true);
    $stopFn = function () use (&$shouldQuit) {
        $shouldQuit = true;
    };
    pcntl_signal(SIGTERM, $stopFn);
    pcntl_signal(SIGINT, $stopFn);
}

function gset(string $schema, string $key, string $val): void
{
    $cmd = sprintf('gsettings set %s %s %s 2>/dev/null', escapeshellarg($schema), escapeshellarg($key), escapeshellarg($val));
    @exec($cmd);
}

function applySystemProxy(?string $host, ?int $socksPort): void
{
    if ($host !== null && $socksPort !== null && $socksPort > 0) {
        gset('org.gnome.system.proxy', 'use-same-proxy', 'false');
        gset('org.gnome.system.proxy', 'ignore-hosts', "['localhost', '127.0.0.0/8', '::1']");
        gset('org.gnome.system.proxy.http', 'enabled', 'false');
        gset('org.gnome.system.proxy.http', 'host', '');
        gset('org.gnome.system.proxy.http', 'port', '0');
        gset('org.gnome.system.proxy.https', 'host', '');
        gset('org.gnome.system.proxy.https', 'port', '0');
        gset('org.gnome.system.proxy.ftp', 'host', '');
        gset('org.gnome.system.proxy.ftp', 'port', '0');
        gset('org.gnome.system.proxy.socks', 'host', $host);
        gset('org.gnome.system.proxy.socks', 'port', (string) $socksPort);
        gset('org.gnome.system.proxy', 'mode', 'manual');
    } else {
        gset('org.gnome.system.proxy', 'mode', 'none');
    }
}

function writeSyncStatus(string $mode, ?string $socks): void
{
    writeGuardedJson(SOCKS_DESKTOP_SYNC_FILE, [
        'pid'   => getmypid(),
        'mode'  => $mode,
        'socks' => $socks,
        'ts'    => time(),
    ]);
}

$lastState = null;
$lastBeat  = 0;

try {
    while (!$shouldQuit) {
        $router = loadRouterConfig();
        $rt = getRouterRuntime($router);
        $wantProxy = ($rt['status'] === 'running') && !empty($rt['socks_open']) && !empty($router['auto_system_proxy']);

        $targetState = $wantProxy
            ? 'manual:' . $router['listen_host'] . ':' . (int) $router['socks_port']
            : 'none';

        if ($targetState !== $lastState) {
            if ($wantProxy) {
                applySystemProxy($router['listen_host'], (int) $router['socks_port']);
                appendTunnelLog(SOCKS_ROUTER_ID, "Proxy del sistema activado automáticamente -> socks5://{$router['listen_host']}:{$router['socks_port']}");
                writeSyncStatus('manual', "{$router['listen_host']}:{$router['socks_port']}");
            } else {
                applySystemProxy(null, null);
                if ($lastState !== null) {
                    appendTunnelLog(SOCKS_ROUTER_ID, 'Proxy del sistema restaurado a directo (none).');
                }
                writeSyncStatus('none', null);
            }
            $lastState = $targetState;
            $lastBeat = time();
        } elseif (time() - $lastBeat >= 5) {
            writeSyncStatus($wantProxy ? 'manual' : 'none', $wantProxy ? "{$router['listen_host']}:{$router['socks_port']}" : null);
            $lastBeat = time();
        }

        sleep(1);
    }
} finally {
    applySystemProxy(null, null);
    @unlink(SOCKS_DESKTOP_SYNC_FILE);
}
