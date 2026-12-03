<?php

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}

require __DIR__ . '/lib.php';

$id = $argv[1] ?? '';
if ($id === '') {
    exit(1);
}

$myPid = getmypid();
writePidFile(runnerPidFile($id), $myPid);

$shouldQuit = false;
$activeProc = null;
$activePid  = null;

if (function_exists('pcntl_async_signals')) {
    pcntl_async_signals(true);
    $handler = function () use (&$shouldQuit, &$activeProc, &$activePid) {
        $shouldQuit = true;
        if ($activePid) {
            killPidTree($activePid);
        }
    };
    pcntl_signal(SIGTERM, $handler);
    pcntl_signal(SIGINT, $handler);
}

$isRouter = ($id === SOCKS_ROUTER_ID);

try {
    while (!$shouldQuit) {
        $currentOwner = readPidFile(runnerPidFile($id));
        if ($currentOwner !== $myPid) {
            break;
        }

        $tunnel = $isRouter ? loadRouterConfig() : findTunnel($id);
        if (!$tunnel || ($tunnel['desired_state'] ?? '') !== 'running') {
            break;
        }

        $type = $isRouter ? 'router' : ($tunnel['type'] ?? 'ssh');
        $listenHost = $tunnel['listen_host'];
        $listenPort = (int) ($isRouter ? $tunnel['socks_port'] : $tunnel['listen_port']);
        $logPrefix = $isRouter ? 'ROUTER: ' : ($type === 'xray' ? 'XRAY: ' : 'SSH: ');

        $pinnedSha = null;
        $pinHost   = '';
        $pinPort   = 443;
        $pinSni    = '';
        $lastPinCheck = time();
        $certRotated  = false;

        if ($type === 'xray' || $type === 'router') {
            try {
                $rawCfg = $isRouter ? buildRouterXrayConfig($tunnel) : buildXrayConfig($tunnel);
                $xrayConfig = json_encode($rawCfg, JSON_UNESCAPED_SLASHES);
                if (!$isRouter) {
                    $parsedPin = parseXrayUri((string) ($tunnel['uri'] ?? ''));
                    if (
                        $parsedPin['security'] === 'tls' &&
                        !empty($parsedPin['insecure']) &&
                        $parsedPin['pcs'] === '' &&
                        $parsedPin['vcn'] === ''
                    ) {
                        foreach ($rawCfg['outbounds'] ?? [] as $ob) {
                            $proto = strtolower((string) ($ob['protocol'] ?? ''));
                            if (in_array($proto, ['freedom', 'blackhole', 'dns', 'loopback'], true)) {
                                continue;
                            }
                            if (!empty($ob['streamSettings']['tlsSettings']['pinnedPeerCertSha256'])) {
                                $pinnedSha = (string) $ob['streamSettings']['tlsSettings']['pinnedPeerCertSha256'];
                                $pinHost   = (string) $parsedPin['host'];
                                $pinPort   = (int) $parsedPin['port'];
                                $pinSni    = $parsedPin['sni'] !== '' ? (string) $parsedPin['sni'] : $pinHost;
                            }
                            break;
                        }
                    }
                }
            } catch (Throwable $e) {
                appendTunnelLog($id, 'Error config Xray: ' . $e->getMessage());
                $isRouter ? setRouterDesiredState('stopped') : setDesiredState($id, 'stopped');
                break;
            }
            $cmd = [SOCKS_XRAY_BIN, 'run', '-c', 'stdin:'];
            $env = array_merge($_ENV, getenv() ?: []);
            $descriptors = [
                0 => ['pipe', 'r'],
                1 => ['pipe', 'w'],
                2 => ['pipe', 'w'],
            ];
            $proc = proc_open($cmd, $descriptors, $pipes, null, $env);
            if (!is_resource($proc)) {
                appendTunnelLog($id, 'Error: no se pudo ejecutar binario Xray.');
                break;
            }
            fwrite($pipes[0], $xrayConfig);
            fclose($pipes[0]);
            stream_set_blocking($pipes[1], false);
        } else {
            $cmd = [
                '/usr/bin/sshpass', '-e',
                '/usr/bin/ssh', '-N',
                '-D', $tunnel['listen_host'] . ':' . $tunnel['listen_port'],
                '-p', (string) $tunnel['ssh_port'],
                '-o', 'StrictHostKeyChecking=no',
                '-o', 'UserKnownHostsFile=/dev/null',
                '-o', 'LogLevel=ERROR',
                '-o', 'ExitOnForwardFailure=yes',
                '-o', 'ServerAliveInterval=15',
                '-o', 'ServerAliveCountMax=3',
                '-o', 'ConnectTimeout=10',
                $tunnel['ssh_user'] . '@' . $tunnel['ssh_host'],
            ];

            $env = array_merge($_ENV, getenv() ?: [], ['SSHPASS' => $tunnel['ssh_pass']]);
            $descriptors = [
                0 => ['file', '/dev/null', 'r'],
                1 => ['file', '/dev/null', 'w'],
                2 => ['pipe', 'w'],
            ];

            $proc = proc_open($cmd, $descriptors, $pipes, null, $env);
            if (!is_resource($proc)) {
                appendTunnelLog($id, 'Error: no se pudo ejecutar sshpass/ssh.');
                break;
            }
        }

        $activeProc = $proc;
        $status = proc_get_status($proc);
        $activePid = $status['pid'] ?? null;
        if ($activePid) {
            writePidFile(sshPidFile($id), $activePid);
        }

        stream_set_blocking($pipes[2], false);
        $stderrBuf = '';
        $announcedReady = false;

        while (!$shouldQuit) {
            $owner = readPidFile(runnerPidFile($id));
            $latest = $isRouter ? loadRouterConfig() : findTunnel($id);
            if ($owner !== $myPid || !$latest || ($latest['desired_state'] ?? '') !== 'running') {
                $shouldQuit = true;
                killPidTree($activePid);
                break;
            }

            if (isset($pipes[1]) && is_resource($pipes[1])) {
                while (($chunk = fread($pipes[1], 4096)) !== false && $chunk !== '') {
                    $stderrBuf .= $chunk;
                }
            }
            while (($chunk = fread($pipes[2], 4096)) !== false && $chunk !== '') {
                $stderrBuf .= $chunk;
            }
            while (($nl = strpos($stderrBuf, "\n")) !== false) {
                $line = trim(substr($stderrBuf, 0, $nl));
                $stderrBuf = substr($stderrBuf, $nl + 1);
                if ($line !== '' && !str_starts_with($line, 'Xray ') && !str_starts_with($line, 'A unified platform')) {
                    appendTunnelLog($id, $logPrefix . $line);
                }
            }

            if (!$announcedReady && isPortListening($listenHost, $listenPort)) {
                $announcedReady = true;
                appendTunnelLog(
                    $id,
                    $isRouter
                        ? "OpenClash Router activo en socks5://{$listenHost}:{$listenPort}"
                        : "Túnel SOCKS5 activo en {$listenHost}:{$listenPort}"
                );
            }

            $st = proc_get_status($proc);
            if (!$st['running']) {
                $exitCode = $st['exitcode'];
                break;
            }

            if ($pinnedSha !== null && (time() - $lastPinCheck) >= 45) {
                $lastPinCheck = time();
                $liveSha = fetchPeerCertSha256($pinHost, $pinPort, $pinSni);
                if ($liveSha !== null && $liveSha !== $pinnedSha) {
                    appendTunnelLog($id, 'Certificado TLS remoto rotado, recargando Xray...');
                    $certRotated = true;
                    killPidTree($activePid);
                    break;
                }
            }

            usleep(250_000);
        }

        if (isset($pipes[1]) && is_resource($pipes[1])) {
            while (($chunk = fread($pipes[1], 4096)) !== false && $chunk !== '') {
                $stderrBuf .= $chunk;
            }
            fclose($pipes[1]);
        }
        while (($chunk = fread($pipes[2], 4096)) !== false && $chunk !== '') {
            $stderrBuf .= $chunk;
        }
        if (trim($stderrBuf) !== '') {
            foreach (explode("\n", trim($stderrBuf)) as $line) {
                $line = trim($line);
                if ($line !== '' && !str_starts_with($line, 'Xray ') && !str_starts_with($line, 'A unified platform')) {
                    appendTunnelLog($id, $logPrefix . $line);
                }
            }
        }

        fclose($pipes[2]);
        $closeCode = proc_close($proc);
        $finalCode = isset($exitCode) ? $exitCode : $closeCode;
        unset($exitCode);
        $activeProc = null;
        $activePid = null;
        clearPidFile(sshPidFile($id));

        if ($shouldQuit) {
            break;
        }

        $latest = $isRouter ? loadRouterConfig() : findTunnel($id);
        if (!$latest || ($latest['desired_state'] ?? '') !== 'running') {
            break;
        }

        if ($certRotated) {
            usleep(150_000);
            continue;
        }

        if (!$isRouter && empty($latest['auto_reconnect'])) {
            appendTunnelLog($id, "Conexión cerrada (código {$finalCode}). Auto-reconexión desactivada.");
            setDesiredState($id, 'stopped');
            break;
        }

        appendTunnelLog($id, "Conexión caída (código {$finalCode}). Reintentando en 3s...");
        for ($i = 0; $i < 15; $i++) {
            $latest = $isRouter ? loadRouterConfig() : findTunnel($id);
            if ($shouldQuit || !$latest || ($latest['desired_state'] ?? '') !== 'running' || readPidFile(runnerPidFile($id)) !== $myPid) {
                $shouldQuit = true;
                break;
            }
            usleep(200_000);
        }
    }
} finally {
    if ($activePid) {
        killPidTree($activePid);
    }
    clearPidFile(sshPidFile($id));
    if (readPidFile(runnerPidFile($id)) === $myPid) {
        clearPidFile(runnerPidFile($id));
    }
}
