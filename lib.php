<?php

if (PHP_SAPI !== 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    http_response_code(403);
    exit;
}

const SOCKS_DATA_DIR = __DIR__ . '/data';
const SOCKS_DB_FILE  = SOCKS_DATA_DIR . '/tunnels.db.php';
const SOCKS_LOCK_FILE = SOCKS_DATA_DIR . '/tunnels.lock';
const SOCKS_PHP_GUARD = "<?php http_response_code(403); exit; ?>\n";

function ensureDataDir(): void
{
    if (!is_dir(SOCKS_DATA_DIR)) {
        mkdir(SOCKS_DATA_DIR, 0775, true);
    }
    $guardIndex = SOCKS_DATA_DIR . '/index.php';
    if (!file_exists($guardIndex)) {
        file_put_contents($guardIndex, SOCKS_PHP_GUARD);
    }
}

function withDbLock(callable $fn)
{
    ensureDataDir();
    $fp = fopen(SOCKS_LOCK_FILE, 'c+');
    if (!$fp) {
        throw new RuntimeException('No se pudo abrir el archivo de bloqueo');
    }
    flock($fp, LOCK_EX);
    try {
        return $fn();
    } finally {
        flock($fp, LOCK_UN);
        fclose($fp);
    }
}

function readDbRaw(): array
{
    ensureDataDir();
    if (!file_exists(SOCKS_DB_FILE)) {
        writeDbRaw([]);
        return [];
    }

    $content = file_get_contents(SOCKS_DB_FILE);
    if ($content === false) {
        return [];
    }
    $pos = strpos($content, "\n");
    $json = $pos !== false ? substr($content, $pos + 1) : $content;
    $data = json_decode($json, true);
    return is_array($data) ? $data : [];
}

function writeDbRaw(array $tunnels): void
{
    ensureDataDir();
    $payload = SOCKS_PHP_GUARD . json_encode(array_values($tunnels), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    $tmp = SOCKS_DB_FILE . '.tmp.' . getmypid();
    file_put_contents($tmp, $payload, LOCK_EX);
    chmod($tmp, 0660);
    rename($tmp, SOCKS_DB_FILE);
}

function loadTunnels(): array
{
    return withDbLock(fn() => readDbRaw());
}

function findTunnel(string $id): ?array
{
    foreach (loadTunnels() as $t) {
        if ($t['id'] === $id) {
            return $t;
        }
    }
    return null;
}

function runnerPidFile(string $id): string
{
    return SOCKS_DATA_DIR . '/runner_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $id) . '.pid.php';
}

function sshPidFile(string $id): string
{
    return SOCKS_DATA_DIR . '/ssh_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $id) . '.pid.php';
}

function logFile(string $id): string
{
    return SOCKS_DATA_DIR . '/log_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $id) . '.log.php';
}

function writePidFile(string $path, int $pid): void
{
    ensureDataDir();
    file_put_contents($path, SOCKS_PHP_GUARD . $pid . "\n", LOCK_EX);
    @chmod($path, 0660);
}

function readPidFile(string $path): ?int
{
    if (!file_exists($path)) {
        return null;
    }
    $content = @file_get_contents($path);
    if ($content === false) {
        return null;
    }
    $lines = explode("\n", trim($content));
    $last = trim(end($lines));
    return ctype_digit($last) ? (int) $last : null;
}

function clearPidFile(string $path): void
{
    if (file_exists($path)) {
        @unlink($path);
    }
}

function isPidAlive(?int $pid): bool
{
    if (!$pid || $pid <= 0) {
        return false;
    }
    if (!posix_kill($pid, 0)) {
        return false;
    }
    $statFile = "/proc/$pid/stat";
    if (is_readable($statFile)) {
        $stat = @file_get_contents($statFile);
        if ($stat !== false && preg_match('/\)\s+(\S)/', $stat, $m)) {
            if ($m[1] === 'Z') {
                return false;
            }
        }
    }
    return true;
}

function isPortListening(string $host, int $port): bool
{
    $fp = @stream_socket_client("tcp://{$host}:{$port}", $e, $s, 0.25);
    if ($fp) {
        fclose($fp);
        return true;
    }
    return false;
}

function formatUptime(int $seconds): string
{
    if ($seconds < 60) {
        return "{$seconds}s";
    }
    $days = intdiv($seconds, 86400);
    $hours = intdiv($seconds % 86400, 3600);
    $mins = intdiv($seconds % 3600, 60);
    $secs = $seconds % 60;
    $parts = [];
    if ($days > 0) $parts[] = "{$days}d";
    if ($hours > 0) $parts[] = "{$hours}h";
    if ($mins > 0) $parts[] = "{$mins}m";
    if ($days === 0 && $hours === 0) $parts[] = "{$secs}s";
    return implode(' ', $parts);
}

function appendTunnelLog(string $id, string $message): void
{
    ensureDataDir();
    $file = logFile($id);
    $line = '[' . date('Y-m-d H:i:s') . '] ' . trim($message);

    $existing = [];
    if (file_exists($file)) {
        $raw = @file_get_contents($file);
        if ($raw !== false) {
            $pos = strpos($raw, "\n");
            $body = $pos !== false ? substr($raw, $pos + 1) : '';
            if ($body !== '') {
                $existing = explode("\n", rtrim($body, "\n"));
            }
        }
    }

    $existing[] = $line;
    if (count($existing) > 200) {
        $existing = array_slice($existing, -200);
    }

    file_put_contents($file, SOCKS_PHP_GUARD . implode("\n", $existing) . "\n", LOCK_EX);
    @chmod($file, 0660);
}

function readTunnelLogs(string $id): array
{
    $file = logFile($id);
    if (!file_exists($file)) {
        return [];
    }
    $raw = @file_get_contents($file);
    if ($raw === false) {
        return [];
    }
    $pos = strpos($raw, "\n");
    $body = $pos !== false ? substr($raw, $pos + 1) : '';
    $body = trim($body);
    return $body === '' ? [] : explode("\n", $body);
}

function getTunnelRuntime(array $t): array
{
    $id = $t['id'];
    $runnerPid = readPidFile(runnerPidFile($id));
    $sshPid    = readPidFile(sshPidFile($id));
    $runnerAlive = isPidAlive($runnerPid);
    $sshAlive    = isPidAlive($sshPid);
    $portOpen    = isPortListening($t['listen_host'], (int) $t['listen_port']);

    if ($runnerAlive && $sshAlive && $portOpen) {
        $status = 'running';
    } elseif ($runnerAlive && ($t['desired_state'] ?? '') === 'running') {
        $status = 'connecting';
    } else {
        $status = 'stopped';
    }

    $uptime = null;
    if ($status === 'running' && file_exists(sshPidFile($id))) {
        $uptime = formatUptime(max(0, time() - (int) filemtime(sshPidFile($id))));
    }

    $logs = readTunnelLogs($id);
    $lastLog = $logs ? end($logs) : null;

    return [
        'status'       => $status,
        'runner_pid'   => $runnerAlive ? $runnerPid : null,
        'ssh_pid'      => $sshAlive ? $sshPid : null,
        'port_open'    => $portOpen,
        'uptime'       => $uptime,
        'last_log'     => $lastLog,
    ];
}

function sanitizeTunnelInput(array $input, ?string $existingId = null): array
{
    $name       = trim((string) ($input['name'] ?? ''));
    $sshHost    = trim((string) ($input['ssh_host'] ?? ''));
    $sshPort    = (int) ($input['ssh_port'] ?? 22);
    $sshUser    = trim((string) ($input['ssh_user'] ?? ''));
    $sshPass    = (string) ($input['ssh_pass'] ?? '');
    $listenHost = trim((string) ($input['listen_host'] ?? '127.0.0.1'));
    $listenPort = (int) ($input['listen_port'] ?? 1080);
    $autoReconn = !empty($input['auto_reconnect']);
    $notes      = trim((string) ($input['notes'] ?? ''));

    if ($name === '') {
        $name = $sshHost;
    }
    if ($sshHost === '' || !preg_match('/^[a-zA-Z0-9._:-]+$/', $sshHost)) {
        throw new InvalidArgumentException('Host SSH inválido');
    }
    if ($sshPort < 1 || $sshPort > 65535) {
        throw new InvalidArgumentException('Puerto SSH inválido (1-65535)');
    }
    if ($sshUser === '' || preg_match('/[\r\n\0\s]/', $sshUser)) {
        throw new InvalidArgumentException('Usuario SSH inválido');
    }
    if ($listenHost === '' || !filter_var($listenHost, FILTER_VALIDATE_IP)) {
        throw new InvalidArgumentException('IP de escucha local inválida (ej. 127.0.0.1)');
    }
    if ($listenPort < 1024 || $listenPort > 65535) {
        throw new InvalidArgumentException('Puerto local SOCKS5 inválido (1024-65535)');
    }

    return withDbLock(function () use (
        $existingId, $name, $sshHost, $sshPort, $sshUser, $sshPass,
        $listenHost, $listenPort, $autoReconn, $notes
    ) {
        $tunnels = readDbRaw();
        foreach ($tunnels as $t) {
            if ($t['id'] !== $existingId && $t['listen_host'] === $listenHost && (int) $t['listen_port'] === $listenPort) {
                throw new InvalidArgumentException("El puerto local {$listenHost}:{$listenPort} ya está asignado al túnel '{$t['name']}'");
            }
        }

        $now = date('c');
        if ($existingId !== null && $existingId !== '') {
            $found = false;
            foreach ($tunnels as &$t) {
                if ($t['id'] === $existingId) {
                    $t['name']           = $name;
                    $t['ssh_host']       = $sshHost;
                    $t['ssh_port']       = $sshPort;
                    $t['ssh_user']       = $sshUser;
                    if ($sshPass !== '') {
                        $t['ssh_pass']   = $sshPass;
                    }
                    $t['listen_host']    = $listenHost;
                    $t['listen_port']    = $listenPort;
                    $t['auto_reconnect'] = $autoReconn;
                    $t['notes']          = $notes;
                    $t['updated_at']     = $now;
                    $saved = $t;
                    $found = true;
                    break;
                }
            }
            unset($t);
            if (!$found) {
                throw new RuntimeException('Túnel no encontrado');
            }
        } else {
            if ($sshPass === '') {
                throw new InvalidArgumentException('La contraseña SSH es obligatoria');
            }
            $id = 'tun-' . bin2hex(random_bytes(4));
            $saved = [
                'id'             => $id,
                'name'           => $name,
                'ssh_host'       => $sshHost,
                'ssh_port'       => $sshPort,
                'ssh_user'       => $sshUser,
                'ssh_pass'       => $sshPass,
                'listen_host'    => $listenHost,
                'listen_port'    => $listenPort,
                'auto_reconnect' => $autoReconn,
                'desired_state'  => 'stopped',
                'notes'          => $notes,
                'created_at'     => $now,
                'updated_at'     => $now,
            ];
            $tunnels[] = $saved;
        }

        writeDbRaw($tunnels);
        return $saved;
    });
}

function setDesiredState(string $id, string $state): void
{
    withDbLock(function () use ($id, $state) {
        $tunnels = readDbRaw();
        foreach ($tunnels as &$t) {
            if ($t['id'] === $id) {
                $t['desired_state'] = $state;
                $t['updated_at']    = date('c');
                break;
            }
        }
        unset($t);
        writeDbRaw($tunnels);
    });
}

function killPidTree(?int $pid): void
{
    if (!$pid || !isPidAlive($pid)) {
        return;
    }
    $children = [];
    @exec('pgrep -P ' . (int) $pid . ' 2>/dev/null', $children);
    $allPids = array_unique(array_filter(array_map('intval', array_merge([$pid], $children)), fn($p) => $p > 0));

    $sigTerm = defined('SIGTERM') ? SIGTERM : 15;
    $sigKill = defined('SIGKILL') ? SIGKILL : 9;

    foreach ($allPids as $p) {
        @posix_kill($p, $sigTerm);
    }
    for ($i = 0; $i < 15; $i++) {
        $anyAlive = false;
        foreach ($allPids as $p) {
            if (isPidAlive($p)) {
                $anyAlive = true;
                break;
            }
        }
        if (!$anyAlive) {
            return;
        }
        usleep(100_000);
    }
    foreach ($allPids as $p) {
        @posix_kill($p, $sigKill);
    }
}

function stopTunnel(string $id): void
{
    setDesiredState($id, 'stopped');

    $sshPid    = readPidFile(sshPidFile($id));
    $runnerPid = readPidFile(runnerPidFile($id));

    killPidTree($sshPid);
    killPidTree($runnerPid);

    clearPidFile(sshPidFile($id));
    clearPidFile(runnerPidFile($id));
    appendTunnelLog($id, 'Túnel detenido.');
}

function startTunnel(string $id): void
{
    $tunnel = findTunnel($id);
    if (!$tunnel) {
        throw new RuntimeException('Túnel no encontrado');
    }

    stopTunnel($id);
    $freeDeadline = microtime(true) + 1.5;
    while (microtime(true) < $freeDeadline && isPortListening($tunnel['listen_host'], (int) $tunnel['listen_port'])) {
        usleep(100_000);
    }
    if (isPortListening($tunnel['listen_host'], (int) $tunnel['listen_port'])) {
        throw new RuntimeException("El puerto {$tunnel['listen_host']}:{$tunnel['listen_port']} ya está ocupado por otro proceso");
    }

    setDesiredState($id, 'running');
    appendTunnelLog($id, "Iniciando puente SOCKS5 en {$tunnel['listen_host']}:{$tunnel['listen_port']} -> {$tunnel['ssh_host']}:{$tunnel['ssh_port']}...");

    $phpBin = PHP_SAPI === 'cli' ? PHP_BINARY : '/usr/bin/php';
    $runner = __DIR__ . '/runner.php';
    $cmd = sprintf(
        'setsid nohup %s %s %s >/dev/null 2>&1 < /dev/null &',
        escapeshellarg($phpBin),
        escapeshellarg($runner),
        escapeshellarg($id)
    );
    exec($cmd);

    // Esperar brevemente a que arranque el puerto o reporte error rápido
    $deadline = microtime(true) + 2.5;
    while (microtime(true) < $deadline) {
        if (isPortListening($tunnel['listen_host'], (int) $tunnel['listen_port'])) {
            break;
        }
        usleep(120_000);
    }
}

function deleteTunnel(string $id): void
{
    stopTunnel($id);
    withDbLock(function () use ($id) {
        $tunnels = array_filter(readDbRaw(), fn($t) => $t['id'] !== $id);
        writeDbRaw($tunnels);
    });
    @unlink(logFile($id));
}

function testTunnelCurl(array $t, string $url): array
{
    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        throw new InvalidArgumentException('URL de prueba inválida');
    }

    $proxy = "{$t['listen_host']}:{$t['listen_port']}";
    $start = microtime(true);

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_PROXY          => $proxy,
        CURLOPT_PROXYTYPE      => CURLPROXY_SOCKS5_HOSTNAME,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_USERAGENT      => 'Mozilla/5.0',
    ]);

    $body  = curl_exec($ch);
    $info  = curl_getinfo($ch);
    $error = curl_error($ch);
    $errno = curl_errno($ch);
    curl_close($ch);

    $latencyMs = (int) round((microtime(true) - $start) * 1000);
    $bodyStr = is_string($body) ? mb_substr($body, 0, 8192) : '';

    return [
        'ok'         => $errno === 0 && (int) $info['http_code'] > 0,
        'http_code'  => (int) ($info['http_code'] ?? 0),
        'latency_ms' => $latencyMs,
        'error'      => $error,
        'errno'      => $errno,
        'body'       => $bodyStr,
    ];
}

function buildPhpSnippet(array $t): string
{
    $proxy = "{$t['listen_host']}:{$t['listen_port']}";
    return <<<PHP
<?php
\$ch = curl_init('https://api.ipify.org?format=json');
curl_setopt_array(\$ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_PROXY          => '{$proxy}',
    CURLOPT_PROXYTYPE      => CURLPROXY_SOCKS5_HOSTNAME,
    CURLOPT_TIMEOUT        => 20,
]);

\$response = curl_exec(\$ch);
if (\$response === false) {
    throw new RuntimeException(curl_error(\$ch));
}
curl_close(\$ch);
echo \$response;
PHP;
}

function buildSystemdUnit(array $t): string
{
    $safeName = preg_replace('/[^a-zA-Z0-9_-]/', '-', $t['id']);
    $pass = str_replace("'", "'\"'\"'", $t['ssh_pass']);
    return <<<INI
# Guardar en /etc/systemd/system/ssh-socks-{$safeName}.service
# Activar: sudo systemctl daemon-reload && sudo systemctl enable --now ssh-socks-{$safeName}

[Unit]
Description=SSH SOCKS5 Proxy - {$t['name']} ({$t['ssh_host']})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/sshpass -p '{$pass}' /usr/bin/ssh -N -D {$t['listen_host']}:{$t['listen_port']} -p {$t['ssh_port']} \\
  -o StrictHostKeyChecking=no \\
  -o UserKnownHostsFile=/dev/null \\
  -o ExitOnForwardFailure=yes \\
  -o ServerAliveInterval=15 \\
  -o ServerAliveCountMax=3 \\
  {$t['ssh_user']}@{$t['ssh_host']}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
INI;
}
