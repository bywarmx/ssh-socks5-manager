<?php

if (PHP_SAPI !== 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    http_response_code(403);
    exit;
}

const SOCKS_DATA_DIR = __DIR__ . '/data';
const SOCKS_DB_FILE  = SOCKS_DATA_DIR . '/tunnels.db.php';
const SOCKS_AUTH_FILE = SOCKS_DATA_DIR . '/auth.db.php';
const SOCKS_ROUTER_FILE = SOCKS_DATA_DIR . '/router.db.php';
const SOCKS_DESKTOP_SYNC_FILE = SOCKS_DATA_DIR . '/desktop_sync.status.php';
const SOCKS_ROUTER_ID = '__router__';
const SOCKS_LOCK_FILE = SOCKS_DATA_DIR . '/tunnels.lock';
const SOCKS_XRAY_BIN  = __DIR__ . '/bin/xray';
const SOCKS_DEFAULT_PASS = '123';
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

function writeGuardedJson(string $file, $data): void
{
    ensureDataDir();
    $payload = SOCKS_PHP_GUARD . json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    $tmp = $file . '.tmp.' . getmypid();
    file_put_contents($tmp, $payload, LOCK_EX);
    chmod($tmp, 0660);
    rename($tmp, $file);
}

function writeDbRaw(array $tunnels): void
{
    writeGuardedJson(SOCKS_DB_FILE, array_values($tunnels));
}

function writeAuthConfig(array $cfg): void
{
    writeGuardedJson(SOCKS_AUTH_FILE, $cfg);
}

function readAuthConfig(): array
{
    return withDbLock(function () {
        if (file_exists(SOCKS_AUTH_FILE)) {
            $content = @file_get_contents(SOCKS_AUTH_FILE);
            if ($content !== false) {
                $pos = strpos($content, "\n");
                $json = $pos !== false ? substr($content, $pos + 1) : $content;
                $data = json_decode($json, true);
                if (is_array($data) && !empty($data['password_hash'])) {
                    return $data;
                }
            }
        }
        $cfg = [
            'password_hash' => password_hash(SOCKS_DEFAULT_PASS, PASSWORD_DEFAULT),
            'updated_at'    => date('c'),
        ];
        writeAuthConfig($cfg);
        return $cfg;
    });
}

function verifyPanelPassword(string $password): bool
{
    $cfg = readAuthConfig();
    return password_verify($password, (string) ($cfg['password_hash'] ?? ''));
}

function changePanelPassword(string $currentPassword, string $newPassword): void
{
    if (!verifyPanelPassword($currentPassword)) {
        throw new InvalidArgumentException('La contraseña actual es incorrecta');
    }
    if ($newPassword === '') {
        throw new InvalidArgumentException('La nueva contraseña no puede estar vacía');
    }
    withDbLock(function () use ($newPassword) {
        writeAuthConfig([
            'password_hash' => password_hash($newPassword, PASSWORD_DEFAULT),
            'updated_at'    => date('c'),
        ]);
    });
}

function startAuthSession(): void
{
    if (PHP_SAPI === 'cli' || session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_name('SOCKS_MGR_SESS');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function isAuthenticated(): bool
{
    return !empty($_SESSION['socks_auth']) && $_SESSION['socks_auth'] === true;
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
    if (!posix_kill($pid, 0) && posix_get_last_error() !== 1) {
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

function fetchPeerCertSha256(string $host, int $port, string $sni): ?string
{
    $ctx = stream_context_create([
        'ssl' => [
            'peer_name'         => $sni !== '' ? $sni : $host,
            'verify_peer'       => false,
            'verify_peer_name'  => false,
            'SNI_enabled'       => true,
            'capture_peer_cert' => true,
        ],
    ]);
    $fp = @stream_socket_client("tls://{$host}:{$port}", $e, $s, 5, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) {
        return null;
    }
    $params = stream_context_get_params($fp);
    fclose($fp);
    $cert = $params['options']['ssl']['peer_certificate'] ?? null;
    if (!$cert) {
        return null;
    }
    $fp256 = @openssl_x509_fingerprint($cert, 'sha256');
    return is_string($fp256) ? strtolower($fp256) : null;
}

function parseXrayUri(string $uri): array
{
    $uri = trim($uri);
    if ($uri === '') {
        throw new InvalidArgumentException('La URI Xray es obligatoria');
    }

    if (str_starts_with($uri, 'vmess://')) {
        $b64 = substr($uri, 8);
        $b64 = strtr($b64, '-_', '+/');
        $pad = strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $json = base64_decode($b64, true);
        $cfg = $json !== false ? json_decode($json, true) : null;
        if (!is_array($cfg) || empty($cfg['add']) || empty($cfg['id'])) {
            throw new InvalidArgumentException('URI vmess:// inválida');
        }
        $host = trim((string) $cfg['add']);
        $port = (int) ($cfg['port'] ?? 443);
        $net  = strtolower((string) ($cfg['net'] ?? 'tcp'));
        $sec  = strtolower((string) ($cfg['tls'] ?? ''));
        $sec  = $sec === 'tls' ? 'tls' : 'none';
        $sni  = trim((string) ($cfg['sni'] ?? $cfg['host'] ?? ''));
        return [
            'proto'       => 'vmess',
            'host'        => $host,
            'port'        => $port,
            'secret'      => trim((string) $cfg['id']),
            'encryption'  => trim((string) ($cfg['scy'] ?? 'auto')),
            'flow'        => '',
            'security'    => $sec,
            'network'     => $net,
            'sni'         => $sni,
            'ws_host'     => trim((string) ($cfg['host'] ?? '')),
            'path'        => trim((string) ($cfg['path'] ?? '/')),
            'serviceName' => trim((string) ($cfg['path'] ?? '')),
            'fp'          => trim((string) ($cfg['fp'] ?? '')),
            'alpn'        => trim((string) ($cfg['alpn'] ?? '')),
            'insecure'    => !empty($cfg['allowInsecure']),
            'pcs'         => '',
            'vcn'         => '',
            'pbk'         => '',
            'sid'         => '',
            'spx'         => '',
            'name'        => trim((string) ($cfg['ps'] ?? '')),
            'label'       => "{$host}:{$port} · {$net}" . ($sec !== 'none' ? " · {$sec}" : ''),
        ];
    }

    $parts = @parse_url($uri);
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    if (!$parts || !in_array($scheme, ['vless', 'trojan'], true) || empty($parts['host']) || empty($parts['user'])) {
        throw new InvalidArgumentException('URI inválida (usa vless://, trojan:// o vmess://)');
    }

    parse_str($parts['query'] ?? '', $q);
    $host = trim((string) $parts['host'], '[]');
    $port = (int) ($parts['port'] ?? 443);
    $network = strtolower(trim((string) ($q['type'] ?? 'tcp')));
    $defaultSec = $scheme === 'trojan' ? 'tls' : 'none';
    $security = strtolower(trim((string) ($q['security'] ?? $defaultSec)));
    $flow = trim((string) ($q['flow'] ?? ''));
    $insecure = (!empty($q['insecure']) && $q['insecure'] !== '0' && $q['insecure'] !== 'false')
             || (!empty($q['allowInsecure']) && $q['allowInsecure'] !== '0' && $q['allowInsecure'] !== 'false');

    $labelParts = ["{$host}:{$port}", $network];
    if ($security !== 'none') {
        $labelParts[] = $security;
    }
    if ($flow !== '') {
        $labelParts[] = $flow;
    }

    return [
        'proto'       => $scheme,
        'host'        => $host,
        'port'        => $port,
        'secret'      => rawurldecode((string) $parts['user']),
        'encryption'  => trim((string) ($q['encryption'] ?? 'none')) ?: 'none',
        'flow'        => $flow,
        'security'    => $security,
        'network'     => $network,
        'sni'         => trim((string) ($q['sni'] ?? '')),
        'ws_host'     => trim((string) ($q['host'] ?? '')),
        'path'        => rawurldecode((string) ($q['path'] ?? '/')) ?: '/',
        'serviceName' => rawurldecode((string) ($q['serviceName'] ?? '')),
        'fp'          => trim((string) ($q['fp'] ?? '')),
        'alpn'        => rawurldecode((string) ($q['alpn'] ?? '')),
        'insecure'    => $insecure,
        'pcs'         => trim((string) ($q['pcs'] ?? $q['pinnedPeerCertSha256'] ?? '')),
        'vcn'         => trim((string) ($q['vcn'] ?? $q['verifyPeerCertByName'] ?? '')),
        'pbk'         => trim((string) ($q['pbk'] ?? '')),
        'sid'         => trim((string) ($q['sid'] ?? '')),
        'spx'         => rawurldecode((string) ($q['spx'] ?? '')),
        'name'        => rawurldecode((string) ($parts['fragment'] ?? '')),
        'label'       => implode(' · ', $labelParts),
    ];
}

function buildXrayConfig(array $tunnel): array
{
    $p = parseXrayUri((string) ($tunnel['uri'] ?? ''));

    $outbound = ['protocol' => $p['proto']];
    if ($p['proto'] === 'vless') {
        $user = [
            'id'         => $p['secret'],
            'encryption' => $p['encryption'],
        ];
        if ($p['flow'] !== '') {
            $user['flow'] = $p['flow'];
        }
        $outbound['settings'] = [
            'vnext' => [[
                'address' => $p['host'],
                'port'    => $p['port'],
                'users'   => [$user],
            ]],
        ];
    } elseif ($p['proto'] === 'trojan') {
        $outbound['settings'] = [
            'servers' => [[
                'address'  => $p['host'],
                'port'     => $p['port'],
                'password' => $p['secret'],
            ]],
        ];
    } elseif ($p['proto'] === 'vmess') {
        $outbound['settings'] = [
            'vnext' => [[
                'address' => $p['host'],
                'port'    => $p['port'],
                'users'   => [[
                    'id'       => $p['secret'],
                    'security' => $p['encryption'] ?: 'auto',
                ]],
            ]],
        ];
    }

    $stream = [
        'network'  => $p['network'],
        'security' => $p['security'],
    ];

    if ($p['network'] === 'ws') {
        $ws = ['path' => $p['path']];
        if ($p['ws_host'] !== '') {
            $ws['headers'] = ['Host' => $p['ws_host']];
        }
        $stream['wsSettings'] = $ws;
    } elseif ($p['network'] === 'grpc') {
        $stream['grpcSettings'] = ['serviceName' => $p['serviceName'] ?: ltrim($p['path'], '/')];
    } elseif ($p['network'] === 'httpupgrade') {
        $hu = ['path' => $p['path']];
        if ($p['ws_host'] !== '') {
            $hu['host'] = $p['ws_host'];
        }
        $stream['httpupgradeSettings'] = $hu;
    } elseif (in_array($p['network'], ['xhttp', 'splithttp'], true)) {
        $xh = ['path' => $p['path']];
        if ($p['ws_host'] !== '') {
            $xh['host'] = $p['ws_host'];
        }
        $stream['xhttpSettings'] = $xh;
    }

    if ($p['security'] === 'tls') {
        $tls = [
            'serverName' => $p['sni'] !== '' ? $p['sni'] : $p['host'],
        ];
        if ($p['alpn'] !== '') {
            $tls['alpn'] = array_values(array_filter(array_map('trim', explode(',', $p['alpn']))));
        }
        if ($p['fp'] !== '') {
            $tls['fingerprint'] = $p['fp'];
        }
        if ($p['pcs'] !== '') {
            $tls['pinnedPeerCertSha256'] = $p['pcs'];
        } elseif ($p['vcn'] !== '') {
            $tls['verifyPeerCertByName'] = $p['vcn'];
        } elseif ($p['insecure']) {
            $sha256 = fetchPeerCertSha256($p['host'], $p['port'], $tls['serverName']);
            if ($sha256 !== null) {
                $tls['pinnedPeerCertSha256'] = $sha256;
            }
        }
        $stream['tlsSettings'] = $tls;
    } elseif ($p['security'] === 'reality') {
        $stream['realitySettings'] = [
            'serverName'  => $p['sni'] !== '' ? $p['sni'] : $p['host'],
            'fingerprint' => $p['fp'] !== '' ? $p['fp'] : 'chrome',
            'publicKey'   => $p['pbk'],
            'shortId'     => $p['sid'],
            'spiderX'     => $p['spx'],
        ];
    }

    $outbound['streamSettings'] = $stream;

    return [
        'log' => ['loglevel' => 'warning'],
        'inbounds' => [[
            'listen'   => $tunnel['listen_host'],
            'port'     => (int) $tunnel['listen_port'],
            'protocol' => 'socks',
            'settings' => ['udp' => true],
        ]],
        'outbounds' => [$outbound],
    ];
}

function sanitizeTunnelInput(array $input, ?string $existingId = null): array
{
    $type       = strtolower(trim((string) ($input['type'] ?? 'ssh')));
    if (!in_array($type, ['ssh', 'xray'], true)) {
        throw new InvalidArgumentException('Tipo de túnel inválido');
    }

    $name       = trim((string) ($input['name'] ?? ''));
    $listenHost = trim((string) ($input['listen_host'] ?? '127.0.0.1'));
    $listenPort = (int) ($input['listen_port'] ?? 1080);
    $autoReconn = !empty($input['auto_reconnect']);
    $notes      = trim((string) ($input['notes'] ?? ''));

    if ($listenHost === '' || !filter_var($listenHost, FILTER_VALIDATE_IP)) {
        throw new InvalidArgumentException('IP de escucha local inválida (ej. 127.0.0.1)');
    }
    if ($listenPort < 1024 || $listenPort > 65535) {
        throw new InvalidArgumentException('Puerto local SOCKS5 inválido (1024-65535)');
    }

    if ($type === 'ssh') {
        $sshHost = trim((string) ($input['ssh_host'] ?? ''));
        $sshPort = (int) ($input['ssh_port'] ?? 22);
        $sshUser = trim((string) ($input['ssh_user'] ?? ''));
        $sshPass = (string) ($input['ssh_pass'] ?? '');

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
    } else {
        $uri = trim((string) ($input['uri'] ?? ''));
        $parsedUri = $uri !== '' ? parseXrayUri($uri) : null;
        if ($name === '' && $parsedUri) {
            $name = $parsedUri['name'] !== '' ? $parsedUri['name'] : $parsedUri['host'];
        }
    }

    return withDbLock(function () use (
        $existingId, $type, $name, $listenHost, $listenPort, $autoReconn, $notes, $input
    ) {
        $router = readRouterConfigRaw();
        if (($router['listen_host'] ?? '') === $listenHost) {
            if ((int) ($router['socks_port'] ?? 0) === $listenPort || ((int) ($router['http_port'] ?? 0) > 0 && (int) $router['http_port'] === $listenPort)) {
                throw new InvalidArgumentException("El puerto local {$listenHost}:{$listenPort} está reservado por el Router OpenClash");
            }
        }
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
                    $t['type']           = $type;
                    $t['name']           = $name !== '' ? $name : ($t['name'] ?? 'Tunnel');
                    $t['listen_host']    = $listenHost;
                    $t['listen_port']    = $listenPort;
                    $t['auto_reconnect'] = $autoReconn;
                    $t['notes']          = $notes;
                    $t['updated_at']     = $now;

                    if ($type === 'ssh') {
                        $t['ssh_host'] = trim((string) ($input['ssh_host'] ?? ''));
                        $t['ssh_port'] = (int) ($input['ssh_port'] ?? 22);
                        $t['ssh_user'] = trim((string) ($input['ssh_user'] ?? ''));
                        $sshPass = (string) ($input['ssh_pass'] ?? '');
                        if ($sshPass !== '') {
                            $t['ssh_pass'] = $sshPass;
                        } elseif (empty($t['ssh_pass'])) {
                            throw new InvalidArgumentException('La contraseña SSH es obligatoria');
                        }
                        unset($t['uri'], $t['proto'], $t['remote_label']);
                    } else {
                        $uri = trim((string) ($input['uri'] ?? ''));
                        if ($uri !== '') {
                            $p = parseXrayUri($uri);
                            $t['uri']          = $uri;
                            $t['proto']        = $p['proto'];
                            $t['remote_label'] = $p['label'];
                        } elseif (empty($t['uri'])) {
                            throw new InvalidArgumentException('La URI Xray es obligatoria');
                        }
                        unset($t['ssh_host'], $t['ssh_port'], $t['ssh_user'], $t['ssh_pass']);
                    }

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
            $id = 'tun-' . bin2hex(random_bytes(4));
            $saved = [
                'id'             => $id,
                'type'           => $type,
                'name'           => $name,
                'listen_host'    => $listenHost,
                'listen_port'    => $listenPort,
                'auto_reconnect' => $autoReconn,
                'desired_state'  => 'stopped',
                'notes'          => $notes,
                'created_at'     => $now,
                'updated_at'     => $now,
            ];
            if ($type === 'ssh') {
                $sshPass = (string) ($input['ssh_pass'] ?? '');
                if ($sshPass === '') {
                    throw new InvalidArgumentException('La contraseña SSH es obligatoria');
                }
                $saved['ssh_host'] = trim((string) ($input['ssh_host'] ?? ''));
                $saved['ssh_port'] = (int) ($input['ssh_port'] ?? 22);
                $saved['ssh_user'] = trim((string) ($input['ssh_user'] ?? ''));
                $saved['ssh_pass'] = $sshPass;
            } else {
                $uri = trim((string) ($input['uri'] ?? ''));
                $p = parseXrayUri($uri);
                if ($saved['name'] === '') {
                    $saved['name'] = $p['name'] !== '' ? $p['name'] : $p['host'];
                }
                $saved['uri']          = $uri;
                $saved['proto']        = $p['proto'];
                $saved['remote_label'] = $p['label'];
            }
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

    $type = $tunnel['type'] ?? 'ssh';
    if ($type === 'xray' && !is_executable(SOCKS_XRAY_BIN)) {
        throw new RuntimeException('Binario Xray no encontrado en bin/xray');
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
    $targetDesc = $type === 'xray'
        ? strtoupper($tunnel['proto'] ?? 'xray') . ' (' . ($tunnel['remote_label'] ?? '') . ')'
        : "{$tunnel['ssh_host']}:{$tunnel['ssh_port']}";
    appendTunnelLog($id, "Iniciando puente SOCKS5 en {$tunnel['listen_host']}:{$tunnel['listen_port']} -> {$targetDesc}...");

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
    $routerAffected = false;
    withDbLock(function () use ($id, &$routerAffected) {
        $tunnels = array_filter(readDbRaw(), fn($t) => $t['id'] !== $id);
        writeDbRaw($tunnels);

        $router = readRouterConfigRaw();
        if (($router['global_target'] ?? 'direct') === $id) {
            $router['global_target'] = 'direct';
            $routerAffected = true;
        }
        foreach ($router['rules'] as &$r) {
            if (($r['target'] ?? '') === $id) {
                $r['target'] = 'direct';
                $r['enabled'] = false;
                $routerAffected = true;
            }
        }
        unset($r);
        if ($routerAffected) {
            $router['updated_at'] = date('c');
            writeRouterConfigRaw($router);
        }
    });
    @unlink(logFile($id));
    if ($routerAffected) {
        reloadRouterIfRunning();
    }
}

// --- OpenClash Router (Beta) ---

function defaultRouterConfig(): array
{
    return [
        'listen_host'       => '127.0.0.1',
        'socks_port'        => 1070,
        'http_port'         => 7890,
        'global_target'     => 'direct',
        'auto_system_proxy' => true,
        'desired_state'     => 'stopped',
        'rules'             => [],
        'updated_at'        => date('c'),
    ];
}

function readRouterConfigRaw(): array
{
    ensureDataDir();
    $def = defaultRouterConfig();
    if (!file_exists(SOCKS_ROUTER_FILE)) {
        writeGuardedJson(SOCKS_ROUTER_FILE, $def);
        return $def;
    }
    $content = @file_get_contents(SOCKS_ROUTER_FILE);
    if ($content === false) {
        return $def;
    }
    $pos = strpos($content, "\n");
    $json = $pos !== false ? substr($content, $pos + 1) : $content;
    $data = json_decode($json, true);
    if (!is_array($data)) {
        return $def;
    }
    $merged = array_merge($def, $data);
    if (!is_array($merged['rules'])) {
        $merged['rules'] = [];
    }
    return $merged;
}

function writeRouterConfigRaw(array $cfg): void
{
    writeGuardedJson(SOCKS_ROUTER_FILE, $cfg);
}

function loadRouterConfig(): array
{
    return withDbLock(fn() => readRouterConfigRaw());
}

function validateRouterTarget(string $target, array $tunnels): string
{
    $target = trim($target);
    if ($target === '' || $target === 'direct' || $target === 'block') {
        return $target === '' ? 'direct' : $target;
    }
    foreach ($tunnels as $t) {
        if ($t['id'] === $target) {
            return $target;
        }
    }
    throw new InvalidArgumentException('Servidor destino no encontrado');
}

function parseRulePatterns(string $raw, string $matchType): array
{
    $tokens = preg_split('/[\r\n,;]+/', $raw) ?: [];
    $out = [];
    foreach ($tokens as $tok) {
        $tok = trim($tok);
        if ($tok === '') {
            continue;
        }
        if ($matchType === 'ip') {
            $parts = explode('/', $tok, 2);
            $ip = trim($parts[0]);
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                throw new InvalidArgumentException("IP/CIDR inválido: {$tok}");
            }
            if (isset($parts[1])) {
                $prefix = trim($parts[1]);
                $maxPrefix = str_contains($ip, ':') ? 128 : 32;
                if (!ctype_digit($prefix) || (int) $prefix < 0 || (int) $prefix > $maxPrefix) {
                    throw new InvalidArgumentException("Máscara CIDR inválida: {$tok}");
                }
                $out[] = "{$ip}/{$prefix}";
            } else {
                $out[] = $ip;
            }
            continue;
        }

        if ($matchType === 'keyword') {
            $kw = strtolower($tok);
            if (preg_match('/[\r\n\0]/', $kw)) {
                throw new InvalidArgumentException("Patrón inválido: {$tok}");
            }
            $out[] = $kw;
            continue;
        }

        if (preg_match('#^https?://#i', $tok)) {
            $parsedHost = parse_url($tok, PHP_URL_HOST);
            if ($parsedHost) {
                $tok = $parsedHost;
            }
        }
        $tok = strtolower(trim($tok));
        $tok = ltrim($tok, '*.');
        $tok = preg_replace('/:\d+$/', '', $tok);
        if ($tok === '' || preg_match('/[^a-z0-9._-]/', $tok)) {
            throw new InvalidArgumentException("Dominio inválido: {$tok}");
        }
        $out[] = $tok;
    }
    $out = array_values(array_unique($out));
    if (!$out) {
        throw new InvalidArgumentException('Debes indicar al menos un sitio, dominio o IP');
    }
    return $out;
}

function saveRouterSettings(array $input): array
{
    $listenHost = trim((string) ($input['listen_host'] ?? '127.0.0.1'));
    $socksPort  = (int) ($input['socks_port'] ?? 1070);
    $httpPort   = (int) ($input['http_port'] ?? 7890);
    $global     = trim((string) ($input['global_target'] ?? 'direct'));
    $hasAutoSys = array_key_exists('auto_system_proxy', $input);
    $autoSys    = !empty($input['auto_system_proxy']);

    if ($listenHost === '' || !filter_var($listenHost, FILTER_VALIDATE_IP)) {
        throw new InvalidArgumentException('IP de escucha del Router inválida');
    }
    if ($socksPort < 1024 || $socksPort > 65535) {
        throw new InvalidArgumentException('Puerto SOCKS5 del Router inválido (1024-65535)');
    }
    if ($httpPort !== 0 && ($httpPort < 1024 || $httpPort > 65535)) {
        throw new InvalidArgumentException('Puerto HTTP del Router inválido (0 para desactivar, o 1024-65535)');
    }
    if ($httpPort === $socksPort) {
        throw new InvalidArgumentException('El puerto HTTP y SOCKS5 del Router no pueden ser iguales');
    }

    return withDbLock(function () use ($listenHost, $socksPort, $httpPort, $global, $hasAutoSys, $autoSys) {
        $tunnels = readDbRaw();
        $global = validateRouterTarget($global, $tunnels);
        foreach ($tunnels as $t) {
            if ($t['listen_host'] === $listenHost) {
                $tp = (int) $t['listen_port'];
                if ($tp === $socksPort || ($httpPort > 0 && $tp === $httpPort)) {
                    throw new InvalidArgumentException("El puerto {$listenHost}:{$tp} ya está en uso por el servidor '{$t['name']}'");
                }
            }
        }
        $cfg = readRouterConfigRaw();
        $cfg['listen_host']   = $listenHost;
        $cfg['socks_port']    = $socksPort;
        $cfg['http_port']     = $httpPort;
        $cfg['global_target'] = $global;
        if ($hasAutoSys) {
            $cfg['auto_system_proxy'] = $autoSys;
        }
        $cfg['updated_at']    = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function saveRouterRule(array $input): array
{
    $id        = trim((string) ($input['id'] ?? ''));
    $name      = trim((string) ($input['name'] ?? ''));
    $matchType = strtolower(trim((string) ($input['match_type'] ?? 'domain')));
    $enabled   = array_key_exists('enabled', $input) ? !empty($input['enabled']) : true;
    $target    = trim((string) ($input['target'] ?? 'direct'));
    $rawPat    = is_array($input['patterns'] ?? null)
        ? implode("\n", $input['patterns'])
        : (string) ($input['patterns'] ?? '');

    if (!in_array($matchType, ['domain', 'full', 'keyword', 'ip'], true)) {
        throw new InvalidArgumentException('Tipo de regla inválido');
    }
    $patterns = parseRulePatterns($rawPat, $matchType);
    if ($name === '') {
        $name = $patterns[0] . (count($patterns) > 1 ? ' (+' . (count($patterns) - 1) . ')' : '');
    }

    return withDbLock(function () use ($id, $name, $matchType, $enabled, $target, $patterns) {
        $tunnels = readDbRaw();
        $target = validateRouterTarget($target, $tunnels);
        $cfg = readRouterConfigRaw();

        if ($id !== '') {
            $found = false;
            foreach ($cfg['rules'] as &$r) {
                if ($r['id'] === $id) {
                    $r['name']       = $name;
                    $r['match_type'] = $matchType;
                    $r['patterns']   = $patterns;
                    $r['target']     = $target;
                    $r['enabled']    = $enabled;
                    $found = true;
                    break;
                }
            }
            unset($r);
            if (!$found) {
                throw new RuntimeException('Regla no encontrada');
            }
        } else {
            $cfg['rules'][] = [
                'id'         => 'rule-' . bin2hex(random_bytes(4)),
                'name'       => $name,
                'match_type' => $matchType,
                'patterns'   => $patterns,
                'target'     => $target,
                'enabled'    => $enabled,
            ];
        }

        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function toggleRouterRule(string $ruleId, bool $enabled): array
{
    return withDbLock(function () use ($ruleId, $enabled) {
        $cfg = readRouterConfigRaw();
        $found = false;
        foreach ($cfg['rules'] as &$r) {
            if ($r['id'] === $ruleId) {
                $r['enabled'] = $enabled;
                $found = true;
                break;
            }
        }
        unset($r);
        if (!$found) {
            throw new RuntimeException('Regla no encontrada');
        }
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function moveRouterRule(string $ruleId, string $dir): array
{
    return withDbLock(function () use ($ruleId, $dir) {
        $cfg = readRouterConfigRaw();
        $rules = array_values($cfg['rules']);
        $idx = null;
        foreach ($rules as $i => $r) {
            if ($r['id'] === $ruleId) {
                $idx = $i;
                break;
            }
        }
        if ($idx === null) {
            throw new RuntimeException('Regla no encontrada');
        }
        $swap = $dir === 'up' ? $idx - 1 : $idx + 1;
        if ($swap >= 0 && $swap < count($rules)) {
            $tmp = $rules[$idx];
            $rules[$idx] = $rules[$swap];
            $rules[$swap] = $tmp;
            $cfg['rules'] = $rules;
            $cfg['updated_at'] = date('c');
            writeRouterConfigRaw($cfg);
        }
        return $cfg;
    });
}

function deleteRouterRule(string $ruleId): array
{
    return withDbLock(function () use ($ruleId) {
        $cfg = readRouterConfigRaw();
        $cfg['rules'] = array_values(array_filter($cfg['rules'], fn($r) => $r['id'] !== $ruleId));
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function routerOutboundTag(string $target, array $tunnelsById): string
{
    if ($target === 'direct' || $target === 'block') {
        return $target;
    }
    if (isset($tunnelsById[$target])) {
        return 'tun_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $target);
    }
    return 'direct';
}

function buildRouterXrayConfig(array $router): array
{
    $tunnels = loadTunnels();
    $tunnelsById = [];
    foreach ($tunnels as $t) {
        $tunnelsById[$t['id']] = $t;
    }

    $globalTarget = (string) ($router['global_target'] ?? 'direct');
    $globalTag = routerOutboundTag($globalTarget, $tunnelsById);

    $usedTunnelIds = [];
    if (isset($tunnelsById[$globalTarget])) {
        $usedTunnelIds[$globalTarget] = true;
    }

    $xrayRules = [];
    foreach ($router['rules'] ?? [] as $r) {
        if (empty($r['enabled'])) {
            continue;
        }
        $patterns = $r['patterns'] ?? [];
        if (!$patterns) {
            continue;
        }
        $target = (string) ($r['target'] ?? 'direct');
        if (isset($tunnelsById[$target])) {
            $usedTunnelIds[$target] = true;
        }
        $tag = routerOutboundTag($target, $tunnelsById);
        $mt = $r['match_type'] ?? 'domain';

        if ($mt === 'ip') {
            $xrayRules[] = [
                'type'        => 'field',
                'ip'          => array_values($patterns),
                'outboundTag' => $tag,
            ];
        } else {
            $prefix = match ($mt) {
                'full'    => 'full:',
                'keyword' => 'keyword:',
                default   => 'domain:',
            };
            $domains = array_map(fn($p) => $prefix . $p, $patterns);
            $xrayRules[] = [
                'type'        => 'field',
                'domain'      => array_values($domains),
                'outboundTag' => $tag,
            ];
        }
    }

    // Regla Global (catch-all) para todos los demás sitios
    $xrayRules[] = [
        'type'        => 'field',
        'network'     => 'tcp,udp',
        'outboundTag' => $globalTag,
    ];

    $outboundsMap = [];
    foreach (array_keys($usedTunnelIds) as $tid) {
        $t = $tunnelsById[$tid];
        $tag = routerOutboundTag($tid, $tunnelsById);
        $outboundsMap[$tag] = [
            'tag'      => $tag,
            'protocol' => 'socks',
            'settings' => [
                'servers' => [[
                    'address' => $t['listen_host'],
                    'port'    => (int) $t['listen_port'],
                ]],
            ],
        ];
    }
    $outboundsMap['direct'] = ['tag' => 'direct', 'protocol' => 'freedom'];
    $outboundsMap['block']  = ['tag' => 'block', 'protocol' => 'blackhole'];

    // Colocar el outbound Global primero como predeterminado de Xray
    $orderedOutbounds = [];
    if (isset($outboundsMap[$globalTag])) {
        $orderedOutbounds[] = $outboundsMap[$globalTag];
        unset($outboundsMap[$globalTag]);
    }
    foreach ($outboundsMap as $ob) {
        $orderedOutbounds[] = $ob;
    }

    $inbounds = [[
        'listen'   => $router['listen_host'],
        'port'     => (int) $router['socks_port'],
        'protocol' => 'socks',
        'settings' => ['udp' => true],
    ]];
    if ((int) ($router['http_port'] ?? 0) > 0) {
        $inbounds[] = [
            'listen'   => $router['listen_host'],
            'port'     => (int) $router['http_port'],
            'protocol' => 'http',
        ];
    }

    return [
        'log'      => ['loglevel' => 'warning'],
        'inbounds' => $inbounds,
        'outbounds' => $orderedOutbounds,
        'routing'  => [
            'domainStrategy' => 'AsIs',
            'rules'          => $xrayRules,
        ],
    ];
}

function ipInCidr(string $ip, string $cidr): bool
{
    if (!str_contains($cidr, '/')) {
        return $ip === $cidr;
    }
    [$net, $mask] = explode('/', $cidr, 2);
    $ipBin = @inet_pton($ip);
    $netBin = @inet_pton($net);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    $bits = (int) $mask;
    $bytes = intdiv($bits, 8);
    $rem = $bits % 8;
    if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
        return false;
    }
    if ($rem > 0) {
        $maskByte = (0xFF << (8 - $rem)) & 0xFF;
        if ((ord($ipBin[$bytes]) & $maskByte) !== (ord($netBin[$bytes]) & $maskByte)) {
            return false;
        }
    }
    return true;
}

function matchRouterRule(array $router, string $url): array
{
    $host = strtolower(trim((string) parse_url($url, PHP_URL_HOST), '[]'));
    $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;

    foreach ($router['rules'] ?? [] as $r) {
        if (empty($r['enabled'])) {
            continue;
        }
        $mt = $r['match_type'] ?? 'domain';
        foreach ($r['patterns'] ?? [] as $pat) {
            $hit = false;
            if ($mt === 'ip') {
                $hit = $isIp && ipInCidr($host, $pat);
            } elseif (!$isIp && $host !== '') {
                if ($mt === 'full') {
                    $hit = ($host === $pat);
                } elseif ($mt === 'keyword') {
                    $hit = str_contains($host, $pat);
                } else {
                    $hit = ($host === $pat || str_ends_with($host, '.' . $pat));
                }
            }
            if ($hit) {
                return [
                    'matched'    => true,
                    'rule_id'    => $r['id'],
                    'rule_name'  => $r['name'],
                    'pattern'    => $pat,
                    'match_type' => $mt,
                    'target'     => $r['target'],
                ];
            }
        }
    }

    return [
        'matched'    => false,
        'rule_id'    => null,
        'rule_name'  => 'Regla Global',
        'pattern'    => '*',
        'match_type' => 'global',
        'target'     => $router['global_target'] ?? 'direct',
    ];
}

function setRouterDesiredState(string $state): void
{
    withDbLock(function () use ($state) {
        $cfg = readRouterConfigRaw();
        $cfg['desired_state'] = $state;
        $cfg['updated_at']    = date('c');
        writeRouterConfigRaw($cfg);
    });
}

function getRouterRuntime(?array $router = null): array
{
    $router = $router ?? loadRouterConfig();
    $runnerPid   = readPidFile(runnerPidFile(SOCKS_ROUTER_ID));
    $procPid     = readPidFile(sshPidFile(SOCKS_ROUTER_ID));
    $runnerAlive = isPidAlive($runnerPid);
    $procAlive   = isPidAlive($procPid);
    $socksOpen   = isPortListening($router['listen_host'], (int) $router['socks_port']);
    $httpPort    = (int) ($router['http_port'] ?? 0);
    $httpOpen    = $httpPort > 0 ? isPortListening($router['listen_host'], $httpPort) : false;

    if ($runnerAlive && $procAlive && $socksOpen) {
        $status = 'running';
    } elseif ($runnerAlive && ($router['desired_state'] ?? '') === 'running') {
        $status = 'connecting';
    } else {
        $status = 'stopped';
    }

    $uptime = null;
    if ($status === 'running' && file_exists(sshPidFile(SOCKS_ROUTER_ID))) {
        $uptime = formatUptime(max(0, time() - (int) filemtime(sshPidFile(SOCKS_ROUTER_ID))));
    }

    $logs = readTunnelLogs(SOCKS_ROUTER_ID);
    $lastLog = $logs ? end($logs) : null;

    return [
        'status'     => $status,
        'runner_pid' => $runnerAlive ? $runnerPid : null,
        'proc_pid'   => $procAlive ? $procPid : null,
        'socks_open' => $socksOpen,
        'http_open'  => $httpOpen,
        'uptime'     => $uptime,
        'last_log'   => $lastLog,
    ];
}

function getDesktopSyncRuntime(): array
{
    if (!file_exists(SOCKS_DESKTOP_SYNC_FILE)) {
        return ['alive' => false, 'mode' => 'unknown', 'socks' => null];
    }
    $raw = @file_get_contents(SOCKS_DESKTOP_SYNC_FILE);
    if ($raw === false) {
        return ['alive' => false, 'mode' => 'unknown', 'socks' => null];
    }
    $pos = strpos($raw, "\n");
    $json = $pos !== false ? substr($raw, $pos + 1) : $raw;
    $data = json_decode($json, true);
    if (!is_array($data)) {
        return ['alive' => false, 'mode' => 'unknown', 'socks' => null];
    }
    $pid = isset($data['pid']) ? (int) $data['pid'] : null;
    $ts  = isset($data['ts']) ? (int) $data['ts'] : 0;
    $alive = isPidAlive($pid) && (time() - $ts) <= 15;
    return [
        'alive' => $alive,
        'pid'   => $alive ? $pid : null,
        'mode'  => (string) ($data['mode'] ?? 'none'),
        'socks' => $data['socks'] ?? null,
    ];
}

function stopRouter(): void
{
    setRouterDesiredState('stopped');
    $procPid   = readPidFile(sshPidFile(SOCKS_ROUTER_ID));
    $runnerPid = readPidFile(runnerPidFile(SOCKS_ROUTER_ID));

    killPidTree($procPid);
    killPidTree($runnerPid);

    clearPidFile(sshPidFile(SOCKS_ROUTER_ID));
    clearPidFile(runnerPidFile(SOCKS_ROUTER_ID));
    appendTunnelLog(SOCKS_ROUTER_ID, 'OpenClash Router detenido.');
}

function startRouter(): void
{
    if (!is_executable(SOCKS_XRAY_BIN)) {
        throw new RuntimeException('Binario Xray no encontrado en bin/xray (necesario para OpenClash Router)');
    }
    $router = loadRouterConfig();
    stopRouter();

    $ports = [(int) $router['socks_port']];
    if ((int) ($router['http_port'] ?? 0) > 0) {
        $ports[] = (int) $router['http_port'];
    }
    $freeDeadline = microtime(true) + 1.5;
    while (microtime(true) < $freeDeadline) {
        $busy = false;
        foreach ($ports as $p) {
            if (isPortListening($router['listen_host'], $p)) {
                $busy = true;
                break;
            }
        }
        if (!$busy) {
            break;
        }
        usleep(100_000);
    }
    foreach ($ports as $p) {
        if (isPortListening($router['listen_host'], $p)) {
            throw new RuntimeException("El puerto {$router['listen_host']}:{$p} ya está ocupado por otro proceso");
        }
    }

    setRouterDesiredState('running');
    appendTunnelLog(SOCKS_ROUTER_ID, "Iniciando OpenClash Router en {$router['listen_host']}:{$router['socks_port']}" . ((int) ($router['http_port'] ?? 0) > 0 ? " (HTTP :{$router['http_port']})" : '') . '...');

    $phpBin = PHP_SAPI === 'cli' ? PHP_BINARY : '/usr/bin/php';
    $runner = __DIR__ . '/runner.php';
    $cmd = sprintf(
        'setsid nohup %s %s %s >/dev/null 2>&1 < /dev/null &',
        escapeshellarg($phpBin),
        escapeshellarg($runner),
        escapeshellarg(SOCKS_ROUTER_ID)
    );
    exec($cmd);

    $deadline = microtime(true) + 2.5;
    while (microtime(true) < $deadline) {
        if (isPortListening($router['listen_host'], (int) $router['socks_port'])) {
            break;
        }
        usleep(120_000);
    }
}

function reloadRouterIfRunning(): bool
{
    $router = loadRouterConfig();
    if (($router['desired_state'] ?? '') === 'running' || isPidAlive(readPidFile(runnerPidFile(SOCKS_ROUTER_ID)))) {
        startRouter();
        return true;
    }
    return false;
}

function testRouterCurl(string $url): array
{
    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        throw new InvalidArgumentException('URL de prueba inválida');
    }
    $router = loadRouterConfig();
    $rt = getRouterRuntime($router);
    if (!$rt['socks_open']) {
        throw new RuntimeException("El Gateway OpenClash ({$router['listen_host']}:{$router['socks_port']}) no está escuchando. Inicia el Router primero.");
    }

    $match = matchRouterRule($router, $url);
    $res = testTunnelCurl([
        'listen_host' => $router['listen_host'],
        'listen_port' => $router['socks_port'],
    ], $url);
    $res['match'] = $match;
    return $res;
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
    $type = $t['type'] ?? 'ssh';
    if ($type === 'xray') {
        $xrayBin = SOCKS_XRAY_BIN;
        $jsonCfg = json_encode(buildXrayConfig($t), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        return <<<INI
# 1. Guardar config JSON en /etc/xray-socks-{$safeName}.json:
# {$jsonCfg}
#
# 2. Guardar unidad en /etc/systemd/system/xray-socks-{$safeName}.service
# Activar: sudo systemctl daemon-reload && sudo systemctl enable --now xray-socks-{$safeName}

[Unit]
Description=Xray SOCKS5 Proxy - {$t['name']}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={$xrayBin} run -c /etc/xray-socks-{$safeName}.json
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
INI;
    }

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
