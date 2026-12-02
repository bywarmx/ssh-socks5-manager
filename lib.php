<?php

if (PHP_SAPI !== 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    http_response_code(403);
    exit;
}

const SOCKS_DATA_DIR = __DIR__ . '/data';
const SOCKS_DB_FILE  = SOCKS_DATA_DIR . '/tunnels.db.php';
const SOCKS_AUTH_FILE = SOCKS_DATA_DIR . '/auth.db.php';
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

function writeDbRaw(array $tunnels): void
{
    ensureDataDir();
    $payload = SOCKS_PHP_GUARD . json_encode(array_values($tunnels), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    $tmp = SOCKS_DB_FILE . '.tmp.' . getmypid();
    file_put_contents($tmp, $payload, LOCK_EX);
    chmod($tmp, 0660);
    rename($tmp, SOCKS_DB_FILE);
}

function writeAuthConfig(array $cfg): void
{
    ensureDataDir();
    $payload = SOCKS_PHP_GUARD . json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    $tmp = SOCKS_AUTH_FILE . '.tmp.' . getmypid();
    file_put_contents($tmp, $payload, LOCK_EX);
    chmod($tmp, 0660);
    rename($tmp, SOCKS_AUTH_FILE);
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
