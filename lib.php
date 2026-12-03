<?php

if (PHP_SAPI !== 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    http_response_code(403);
    exit;
}

const SOCKS_DATA_DIR = __DIR__ . '/data';
const SOCKS_DB_FILE  = SOCKS_DATA_DIR . '/tunnels.db.php';
const SOCKS_AUTH_FILE = SOCKS_DATA_DIR . '/auth.db.php';
const SOCKS_ROUTER_FILE = SOCKS_DATA_DIR . '/router.db.php';
const SOCKS_ROUTER_STATS_FILE = SOCKS_DATA_DIR . '/router_stats.db.php';
const SOCKS_PROFILES_FILE = SOCKS_DATA_DIR . '/profiles.db.php';
const SOCKS_PING_CACHE_FILE = SOCKS_DATA_DIR . '/ping_cache.db.php';
const SOCKS_RULE_PROVIDERS_FILE = __DIR__ . '/rule_providers.json';
const SOCKS_DESKTOP_SYNC_FILE = SOCKS_DATA_DIR . '/desktop_sync.status.php';
const SOCKS_ROUTER_ID = '__router__';
const SOCKS_XRAY_API_PORT = 10085;
const SOCKS_OC_MOD_VERSION = '0.47.110-PC';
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

    $fp = @fopen($file, 'c+');
    if ($fp === false) {
        return;
    }
    if (!flock($fp, LOCK_EX)) {
        fclose($fp);
        return;
    }

    $existing = [];
    $raw = stream_get_contents($fp);
    if ($raw !== false && $raw !== '') {
        $pos = strpos($raw, "\n");
        $body = $pos !== false ? substr($raw, $pos + 1) : '';
        if ($body !== '') {
            $existing = explode("\n", rtrim($body, "\n"));
        }
    }

    $existing[] = $line;
    if ($id === SOCKS_ROUTER_ID) {
        $connCount = 0;
        for ($i = count($existing) - 1; $i >= 0; $i--) {
            if (str_contains($existing[$i], ' accepted ')) {
                $connCount++;
                if ($connCount > 150) {
                    unset($existing[$i]);
                }
            }
        }
        $existing = array_values($existing);
        if (count($existing) > 170) {
            $existing = array_slice($existing, -170);
        }
    } elseif (count($existing) > 200) {
        $existing = array_slice($existing, -200);
    }

    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, SOCKS_PHP_GUARD . implode("\n", $existing) . "\n");
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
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

function extractXrayOutboundEndpoint(array $ob): array
{
    if (!empty($ob['settings']['vnext'][0]) && is_array($ob['settings']['vnext'][0])) {
        $v = $ob['settings']['vnext'][0];
        return [(string) ($v['address'] ?? ''), (int) ($v['port'] ?? 443)];
    }
    if (!empty($ob['settings']['servers'][0]) && is_array($ob['settings']['servers'][0])) {
        $s = $ob['settings']['servers'][0];
        return [(string) ($s['address'] ?? ''), (int) ($s['port'] ?? 443)];
    }
    return [(string) ($ob['address'] ?? $ob['server'] ?? ''), (int) ($ob['port'] ?? 443)];
}

function normalizeFlatXrayOutbound(array $j): array
{
    $proto = strtolower(trim((string) ($j['protocol'] ?? $j['proto'] ?? 'vless')));
    if ($proto === 'ss') {
        $proto = 'shadowsocks';
    } elseif ($proto === 'socks5') {
        $proto = 'socks';
    }
    $host  = trim((string) ($j['address'] ?? $j['server'] ?? $j['add'] ?? ''));
    $port  = (int) ($j['port'] ?? 443);
    $user  = trim((string) ($j['username'] ?? $j['user'] ?? ''));
    $pass  = trim((string) ($j['password'] ?? $j['pass'] ?? ''));
    $id    = trim((string) ($j['id'] ?? $j['uuid'] ?? ($pass !== '' ? $pass : ($j['secret'] ?? ''))));
    $needsSecret = !in_array($proto, ['socks', 'http'], true);
    if ($host === '' || ($needsSecret && $id === '')) {
        throw new InvalidArgumentException('JSON Xray incompleto (falta address/server o id/password)');
    }
    if ($port < 1 || $port > 65535) {
        throw new InvalidArgumentException('Puerto inválido en JSON Xray');
    }
    $enc    = trim((string) ($j['encryption'] ?? ($proto === 'vmess' ? 'auto' : 'none')));
    $method = trim((string) ($j['method'] ?? $j['cipher'] ?? ($j['encryption'] ?? ''))) ?: 'aes-256-gcm';
    $flow   = trim((string) ($j['flow'] ?? ''));
    $net    = strtolower(trim((string) ($j['network'] ?? $j['type'] ?? 'tcp'))) ?: 'tcp';
    $sec    = strtolower(trim((string) ($j['security'] ?? ($proto === 'trojan' ? 'tls' : 'none')))) ?: 'none';
    $sni    = trim((string) ($j['sni'] ?? $j['serverName'] ?? ''));
    $fp     = trim((string) ($j['fp'] ?? $j['fingerprint'] ?? ''));
    $path   = (string) ($j['path'] ?? '/');
    $wsh    = trim((string) ($j['host'] ?? $j['ws_host'] ?? ''));
    $alpn   = $j['alpn'] ?? '';
    $insec  = !empty($j['allowInsecure']) || !empty($j['insecure']);

    $ob = ['protocol' => $proto];
    if ($proto === 'vless') {
        $u = ['id' => $id, 'encryption' => $enc ?: 'none'];
        if ($flow !== '') {
            $u['flow'] = $flow;
        }
        $ob['settings'] = ['vnext' => [['address' => $host, 'port' => $port, 'users' => [$u]]]];
    } elseif ($proto === 'trojan') {
        $ob['settings'] = ['servers' => [['address' => $host, 'port' => $port, 'password' => $id]]];
    } elseif ($proto === 'shadowsocks') {
        $ob['settings'] = ['servers' => [[
            'address'  => $host,
            'port'     => $port,
            'method'   => $method,
            'password' => $id,
        ]]];
    } elseif (in_array($proto, ['socks', 'http'], true)) {
        $srv = ['address' => $host, 'port' => $port];
        if ($user !== '' || $pass !== '') {
            $srv['users'] = [['user' => $user, 'pass' => $pass]];
        }
        $ob['settings'] = ['servers' => [$srv]];
    } else {
        $ob['settings'] = ['vnext' => [['address' => $host, 'port' => $port, 'users' => [['id' => $id, 'security' => $enc ?: 'auto']]]]];
    }
    $stream = ['network' => $net, 'security' => $sec];
    if ($net === 'ws') {
        $ws = ['path' => $path ?: '/'];
        if ($wsh !== '') $ws['headers'] = ['Host' => $wsh];
        $stream['wsSettings'] = $ws;
    } elseif ($net === 'grpc') {
        $stream['grpcSettings'] = ['serviceName' => (string) ($j['serviceName'] ?? ltrim($path, '/'))];
    } elseif ($net === 'httpupgrade') {
        $hu = ['path' => $path ?: '/'];
        if ($wsh !== '') $hu['host'] = $wsh;
        $stream['httpupgradeSettings'] = $hu;
    } elseif (in_array($net, ['xhttp', 'splithttp'], true)) {
        $xh = ['path' => $path ?: '/'];
        if ($wsh !== '') $xh['host'] = $wsh;
        $stream['xhttpSettings'] = $xh;
    }
    if ($sec === 'tls') {
        $tls = ['serverName' => $sni !== '' ? $sni : $host];
        if (is_array($alpn) && $alpn) {
            $tls['alpn'] = array_values($alpn);
        } elseif (is_string($alpn) && trim($alpn) !== '') {
            $tls['alpn'] = array_values(array_filter(array_map('trim', explode(',', $alpn))));
        }
        if ($fp !== '') $tls['fingerprint'] = $fp;
        if (!empty($j['pinnedPeerCertSha256']) || !empty($j['pcs'])) {
            $tls['pinnedPeerCertSha256'] = trim((string) ($j['pinnedPeerCertSha256'] ?? $j['pcs']));
        } elseif (!empty($j['verifyPeerCertByName']) || !empty($j['vcn'])) {
            $tls['verifyPeerCertByName'] = trim((string) ($j['verifyPeerCertByName'] ?? $j['vcn']));
        } elseif ($insec) {
            $tls['allowInsecure'] = true;
        }
        $stream['tlsSettings'] = $tls;
    } elseif ($sec === 'reality') {
        $stream['realitySettings'] = [
            'serverName'  => $sni !== '' ? $sni : $host,
            'fingerprint' => $fp !== '' ? $fp : 'chrome',
            'publicKey'   => trim((string) ($j['publicKey'] ?? $j['pbk'] ?? '')),
            'shortId'     => trim((string) ($j['shortId'] ?? $j['sid'] ?? '')),
            'spiderX'     => (string) ($j['spiderX'] ?? $j['spx'] ?? ''),
        ];
    }
    if (!empty($stream['network']) && !(in_array($proto, ['shadowsocks', 'socks', 'http'], true) && $net === 'tcp' && $sec === 'none')) {
        $ob['streamSettings'] = $stream;
    }
    return $ob;
}

function parseXrayJsonInput(string $raw): array
{
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        throw new InvalidArgumentException('JSON Xray inválido: ' . json_last_error_msg());
    }

    $remarks = trim((string) ($decoded['remarks'] ?? $decoded['ps'] ?? $decoded['name'] ?? ''));
    $baseCfg = null;
    $outbounds = [];

    if (isset($decoded['outbounds']) && is_array($decoded['outbounds'])) {
        $baseCfg = $decoded;
        $outbounds = $decoded['outbounds'];
    } elseif (array_is_list($decoded)) {
        $outbounds = $decoded;
    } elseif (isset($decoded['protocol'])) {
        if (isset($decoded['settings']) && is_array($decoded['settings'])) {
            $outbounds = [$decoded];
        } else {
            $outbounds = [normalizeFlatXrayOutbound($decoded)];
        }
    } elseif (isset($decoded['address']) || isset($decoded['server']) || isset($decoded['add'])) {
        $outbounds = [normalizeFlatXrayOutbound($decoded)];
    } else {
        throw new InvalidArgumentException('JSON sin bloque outbounds ni protocolo VLESS/Trojan/VMess válido');
    }

    $skipProtos = ['freedom', 'blackhole', 'dns', 'loopback'];
    $proxyIdx = null;
    $proxyOb  = null;
    foreach ($outbounds as $idx => $ob) {
        if (!is_array($ob)) continue;
        $proto = strtolower((string) ($ob['protocol'] ?? ''));
        if ($proto !== '' && !in_array($proto, $skipProtos, true)) {
            $proxyIdx = $idx;
            $proxyOb  = $ob;
            break;
        }
    }
    if ($proxyOb === null) {
        throw new InvalidArgumentException('No se encontró un outbound proxy (vless/trojan/vmess/...) en el JSON');
    }

    $proto = strtolower((string) ($proxyOb['protocol'] ?? 'xray'));
    [$host, $port] = extractXrayOutboundEndpoint($proxyOb);
    if ($host === '') {
        throw new InvalidArgumentException('El outbound JSON no contiene dirección de servidor (address)');
    }
    $stream = is_array($proxyOb['streamSettings'] ?? null) ? $proxyOb['streamSettings'] : [];
    $net    = strtolower((string) ($stream['network'] ?? 'tcp')) ?: 'tcp';
    $sec    = strtolower((string) ($stream['security'] ?? 'none')) ?: 'none';
    $tls    = is_array($stream['tlsSettings'] ?? null) ? $stream['tlsSettings'] : [];
    $real   = is_array($stream['realitySettings'] ?? null) ? $stream['realitySettings'] : [];
    $sni    = trim((string) ($tls['serverName'] ?? $real['serverName'] ?? ''));
    $pcs    = trim((string) ($tls['pinnedPeerCertSha256'] ?? ''));
    $vcn    = trim((string) ($tls['verifyPeerCertByName'] ?? ''));
    $insec  = !empty($tls['allowInsecure']);

    if ($remarks === '') {
        $remarks = trim((string) ($proxyOb['tag'] ?? ''));
        if ($remarks === '' || in_array(strtolower($remarks), ['proxy', 'out', 'vless', 'vmess', 'trojan'], true)) {
            $remarks = $host;
        }
    }

    return [
        'is_json'     => true,
        'json_base'   => $baseCfg,
        'outbounds'   => $outbounds,
        'proxy_idx'   => $proxyIdx,
        'proto'       => $proto,
        'host'        => $host,
        'port'        => $port,
        'secret'      => '',
        'encryption'  => '',
        'flow'        => '',
        'security'    => $sec,
        'network'     => $net,
        'sni'         => $sni,
        'ws_host'     => '',
        'path'        => '/',
        'serviceName' => '',
        'fp'          => '',
        'alpn'        => '',
        'insecure'    => $insec,
        'pcs'         => $pcs,
        'vcn'         => $vcn,
        'pbk'         => '',
        'sid'         => '',
        'spx'         => '',
        'name'        => $remarks,
        'label'       => "{$host}:{$port} · {$net}" . ($sec !== 'none' ? " · {$sec}" : '') . ' · JSON',
    ];
}

function parseXrayUri(string $uri): array
{
    $uri = trim($uri);
    if ($uri === '') {
        throw new InvalidArgumentException('La URI o JSON Xray es obligatorio');
    }
    if (str_starts_with($uri, '{') || str_starts_with($uri, '[')) {
        return parseXrayJsonInput($uri);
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

    if (!empty($p['is_json'])) {
        $cfg = is_array($p['json_base'] ?? null) ? $p['json_base'] : [];
        $outbounds = $p['outbounds'];
        foreach ($outbounds as $idx => &$ob) {
            if (!is_array($ob)) continue;
            if (isset($ob['streamSettings']['tlsSettings']) && is_array($ob['streamSettings']['tlsSettings'])) {
                $tls = &$ob['streamSettings']['tlsSettings'];
                $allowInsec = !empty($tls['allowInsecure']);
                unset($tls['allowInsecure']);
                if (
                    $allowInsec &&
                    empty($tls['pinnedPeerCertSha256']) &&
                    empty($tls['verifyPeerCertByName'])
                ) {
                    [$oHost, $oPort] = extractXrayOutboundEndpoint($ob);
                    $oSni = trim((string) ($tls['serverName'] ?? '')) ?: $oHost;
                    if ($oHost !== '') {
                        $sha256 = fetchPeerCertSha256($oHost, $oPort, $oSni);
                        if ($sha256 !== null) {
                            $tls['pinnedPeerCertSha256'] = $sha256;
                        }
                    }
                }
                unset($tls);
            }
        }
        unset($ob);

        $proxyIdx = $p['proxy_idx'] ?? 0;
        if ($proxyIdx > 0 && isset($outbounds[$proxyIdx]) && empty($cfg['routing']['rules'])) {
            $mainOb = $outbounds[$proxyIdx];
            array_splice($outbounds, $proxyIdx, 1);
            array_unshift($outbounds, $mainOb);
        }

        unset($cfg['stats'], $cfg['api'], $cfg['observatory']);
        $cfg['log'] = ['loglevel' => 'warning'];
        $cfg['inbounds'] = [[
            'listen'   => $tunnel['listen_host'],
            'port'     => (int) $tunnel['listen_port'],
            'protocol' => 'socks',
            'settings' => ['udp' => true],
        ]];
        $cfg['outbounds'] = array_values($outbounds);
        return $cfg;
    }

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
    $selfPid = function_exists('getmypid') ? (int) getmypid() : 0;
    $allPids = array_unique(array_filter(array_map('intval', array_merge([$pid], $children)), fn($p) => $p > 0 && $p !== $selfPid));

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
        foreach ($router['groups'] as &$g) {
            $origCount = count($g['members'] ?? []);
            $g['members'] = array_values(array_filter($g['members'] ?? [], fn($mid) => $mid !== $id));
            if (count($g['members']) !== $origCount) {
                $routerAffected = true;
            }
        }
        unset($g);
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
        'api_port'          => SOCKS_XRAY_API_PORT,
        'cn_port'           => 9090,
        'dashboard_secret'  => '',
        'default_dashboard' => 'zashboard',
        'db_forward_domain' => '',
        'db_forward_port'   => 0,
        'db_forward_ssl'    => false,
        'proxy_auth_user'   => '',
        'proxy_auth_pass'   => '',
        'proxy_mode'        => 'rule',
        'global_target'     => 'direct',
        'sniffer'           => true,
        'disable_quic'      => true,
        'udp_proxy'         => true,
        'respect_rules'     => true,
        'bypass_lan'        => true,
        'router_self_proxy' => true,
        'skip_proxy_address'=> false,
        'china_ip_route'    => '0',
        'common_ports_only' => false,
        'common_ports'      => '21,22,23,53,80,123,143,443,465,587,853,993,995,8080,8443',
        'ipv6_enable'       => false,
        'ipv6_dns'          => false,
        'delay_start'       => 0,
        'log_size_kb'       => 1024,
        'log_level'         => 'warning',
        'dns_server'        => '1.1.1.1',
        'fakeip_range'      => '198.18.0.1/16',
        'fakeip_filter_mode'=> 'blacklist',
        'custom_dns_bypass' => '',
        'wan_ac_mode'       => '0',
        'wan_ac_black_ips'  => '',
        'wan_ac_black_ports'=> '',
        'auto_restart'      => false,
        'auto_restart_week' => '*',
        'auto_restart_hour' => 4,
        'geoip_custom_url'  => 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat',
        'geosite_custom_url'=> 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
        'urltest_tolerance' => 0,
        'urltest_interval'  => 30,
        'urltest_url'       => 'https://www.gstatic.com/generate_204',
        'enable_tcp_concurrent' => false,
        'enable_unified_delay'  => false,
        'global_ua'         => '0',
        'geodata_loader'    => 'standard',
        'custom_hosts'      => '',
        'overwrite_rules'   => '',
        'subscriptions'     => [],
        'auto_sub_update'   => false,
        'auto_sub_interval' => 60,
        'auto_system_proxy' => true,
        'active_profile'    => 'default',
        'desired_state'     => 'stopped',
        'groups'            => [],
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
    if (!in_array($merged['proxy_mode'], ['rule', 'global', 'direct'], true)) {
        $merged['proxy_mode'] = 'rule';
    }
    if (!is_array($merged['groups'])) {
        $merged['groups'] = [];
    }
    if (!is_array($merged['rules'])) {
        $merged['rules'] = [];
    }
    $merged['rules'] = sortRouterRules($merged['rules']);
    return $merged;
}

function sortRouterRules(array $rules): array
{
    $active = [];
    $inactive = [];
    foreach ($rules as $r) {
        if (!empty($r['enabled'])) {
            $active[] = $r;
        } else {
            $inactive[] = $r;
        }
    }
    return array_merge($active, $inactive);
}

function writeRouterConfigRaw(array $cfg): void
{
    if (isset($cfg['rules']) && is_array($cfg['rules'])) {
        $cfg['rules'] = sortRouterRules($cfg['rules']);
    }
    writeGuardedJson(SOCKS_ROUTER_FILE, $cfg);
}

function loadRouterConfig(): array
{
    return withDbLock(fn() => readRouterConfigRaw());
}

function validateRouterTarget(string $target, array $tunnels, array $groups = []): string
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
    foreach ($groups as $g) {
        if (($g['id'] ?? '') === $target) {
            return $target;
        }
    }
    throw new InvalidArgumentException('Servidor o grupo destino no encontrado');
}

function parseClashPatternEntry(string $tok): ?string
{
    $tok = preg_replace('/\s+#.*$/', '', trim($tok));
    if ($tok === '' || str_starts_with($tok, '#') || strcasecmp($tok, 'payload:') === 0) {
        return null;
    }
    $tok = ltrim($tok, "- \t");
    $tok = trim($tok, "\"' ");
    $tok = preg_replace('/\s+#.*$/', '', $tok);
    if ($tok === '') {
        return null;
    }

    if (str_contains($tok, ',')) {
        $parts = array_map('trim', explode(',', $tok));
        $kind = strtoupper($parts[0] ?? '');
        $val  = $parts[1] ?? '';
        if ($val === '') {
            return null;
        }
        if ($kind === 'IP-CIDR6') {
            $kind = 'IP-CIDR';
        }
        if ($kind === 'IP-CIDR') {
            $ipParts = explode('/', $val, 2);
            $ip = trim($ipParts[0]);
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                throw new InvalidArgumentException("IP/CIDR inválido: {$tok}");
            }
            if (isset($ipParts[1])) {
                $prefix = trim($ipParts[1]);
                $maxPrefix = str_contains($ip, ':') ? 128 : 32;
                if (!ctype_digit($prefix) || (int) $prefix < 0 || (int) $prefix > $maxPrefix) {
                    throw new InvalidArgumentException("Máscara CIDR inválida: {$tok}");
                }
                return "IP-CIDR,{$ip}/{$prefix}";
            }
            return "IP-CIDR,{$ip}";
        }
        if ($kind === 'DST-PORT') {
            if (!preg_match('/^\d{1,5}(-\d{1,5})?$/', $val)) {
                throw new InvalidArgumentException("Puerto inválido: {$tok}");
            }
            return "DST-PORT,{$val}";
        }
        if (in_array($kind, ['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'], true)) {
            $val = strtolower($val);
            if ($kind === 'DOMAIN-KEYWORD') {
                if (preg_match('/[\r\n\0]/', $val)) {
                    throw new InvalidArgumentException("Patrón inválido: {$tok}");
                }
                return "DOMAIN-KEYWORD,{$val}";
            }
            $val = ltrim($val, '*.');
            $val = preg_replace('/:\d+$/', '', $val);
            if ($val === '' || preg_match('/[^a-z0-9._-]/', $val)) {
                throw new InvalidArgumentException("Dominio inválido: {$tok}");
            }
            return "{$kind},{$val}";
        }
        return null;
    }

    if (filter_var(explode('/', $tok, 2)[0], FILTER_VALIDATE_IP)) {
        return parseClashPatternEntry('IP-CIDR,' . $tok);
    }
    if (preg_match('#^https?://#i', $tok)) {
        $parsedHost = parse_url($tok, PHP_URL_HOST);
        if ($parsedHost) {
            $tok = $parsedHost;
        }
    }
    $tok = strtolower(ltrim($tok, '*.'));
    $tok = preg_replace('/:\d+$/', '', $tok);
    if ($tok === '' || preg_match('/[^a-z0-9._-]/', $tok)) {
        throw new InvalidArgumentException("Patrón Clash inválido: {$tok}");
    }
    return "DOMAIN-SUFFIX,{$tok}";
}

function parseRulePatterns(string $raw, string $matchType): array
{
    if ($matchType === 'clash') {
        $lines = preg_split('/[\r\n;]+/', $raw) ?: [];
        $out = [];
        foreach ($lines as $ln) {
            $entry = parseClashPatternEntry($ln);
            if ($entry !== null) {
                $out[] = $entry;
            }
        }
        $out = array_values(array_unique($out));
        if (!$out) {
            throw new InvalidArgumentException('Debes indicar al menos una regla Clash válida (DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, DST-PORT)');
        }
        return $out;
    }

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
    return withDbLock(function () use ($input) {
        $tunnels = readDbRaw();
        $cfg = readRouterConfigRaw();

        $listenHost = trim((string) ($input['listen_host'] ?? $cfg['listen_host'] ?? '127.0.0.1'));
        $socksPort  = (int) ($input['socks_port'] ?? $cfg['socks_port'] ?? 1070);
        $httpPort   = (int) ($input['http_port'] ?? $cfg['http_port'] ?? 7890);
        $apiPort    = (int) ($input['api_port'] ?? $cfg['api_port'] ?? SOCKS_XRAY_API_PORT);
        $cnPort     = (int) ($input['cn_port'] ?? $cfg['cn_port'] ?? 9090);
        $global     = trim((string) ($input['global_target'] ?? $cfg['global_target'] ?? 'direct'));
        $proxyMode  = strtolower(trim((string) ($input['proxy_mode'] ?? $cfg['proxy_mode'] ?? 'rule')));

        if (!in_array($proxyMode, ['rule', 'global', 'direct'], true)) {
            throw new InvalidArgumentException('Modo de proxy inválido (usa rule, global o direct)');
        }
        if ($listenHost === '' || !filter_var($listenHost, FILTER_VALIDATE_IP)) {
            throw new InvalidArgumentException('IP de escucha del Router inválida');
        }
        if ($socksPort < 1024 || $socksPort > 65535) {
            throw new InvalidArgumentException('Puerto SOCKS5 del Router inválido (1024-65535)');
        }
        if ($httpPort !== 0 && ($httpPort < 1024 || $httpPort > 65535)) {
            throw new InvalidArgumentException('Puerto HTTP del Router inválido (0 para desactivar, o 1024-65535)');
        }
        if ($apiPort < 1024 || $apiPort > 65535) {
            throw new InvalidArgumentException('Puerto API Xray inválido (1024-65535)');
        }
        if ($cnPort < 1024 || $cnPort > 65535) {
            throw new InvalidArgumentException('Puerto Control Panel (cn_port) inválido (1024-65535)');
        }
        if ($httpPort === $socksPort) {
            throw new InvalidArgumentException('El puerto HTTP y SOCKS5 del Router no pueden ser iguales');
        }

        $global = validateRouterTarget($global, $tunnels, $cfg['groups'] ?? []);
        foreach ($tunnels as $t) {
            if ($t['listen_host'] === $listenHost) {
                $tp = (int) $t['listen_port'];
                if ($tp === $socksPort || ($httpPort > 0 && $tp === $httpPort) || $tp === $apiPort || $tp === $cnPort) {
                    throw new InvalidArgumentException("El puerto {$listenHost}:{$tp} ya está en uso por el servidor '{$t['name']}'");
                }
            }
        }

        $cfg['listen_host']   = $listenHost;
        $cfg['socks_port']    = $socksPort;
        $cfg['http_port']     = $httpPort;
        $cfg['api_port']      = $apiPort;
        $cfg['cn_port']       = $cnPort;
        $cfg['global_target'] = $global;
        $cfg['proxy_mode']    = $proxyMode;

        foreach ([
            'sniffer', 'disable_quic', 'auto_system_proxy', 'udp_proxy', 'respect_rules',
            'bypass_lan', 'router_self_proxy', 'skip_proxy_address', 'common_ports_only',
            'ipv6_enable', 'ipv6_dns', 'db_forward_ssl', 'auto_restart',
            'enable_tcp_concurrent', 'enable_unified_delay', 'auto_sub_update'
        ] as $bk) {
            if (array_key_exists($bk, $input)) {
                $cfg[$bk] = !empty($input[$bk]);
            }
        }
        foreach (['delay_start', 'log_size_kb', 'db_forward_port', 'auto_restart_hour', 'urltest_tolerance', 'urltest_interval', 'auto_sub_interval'] as $ik) {
            if (array_key_exists($ik, $input)) {
                $cfg[$ik] = max(0, (int) $input[$ik]);
            }
        }
        if (array_key_exists('log_level', $input)) {
            $ll = strtolower(trim((string) $input['log_level']));
            if (in_array($ll, ['debug', 'info', 'warning', 'error', 'none'], true)) {
                $cfg['log_level'] = $ll;
            }
        }
        foreach ([
            'dashboard_secret', 'default_dashboard', 'db_forward_domain',
            'proxy_auth_user', 'proxy_auth_pass', 'common_ports', 'dns_server',
            'fakeip_range', 'fakeip_filter_mode', 'custom_dns_bypass',
            'wan_ac_mode', 'wan_ac_black_ips', 'wan_ac_black_ports',
            'china_ip_route', 'auto_restart_week', 'geoip_custom_url', 'geosite_custom_url',
            'urltest_url', 'global_ua', 'geodata_loader', 'custom_hosts', 'overwrite_rules'
        ] as $sk) {
            if (array_key_exists($sk, $input)) {
                $cfg[$sk] = (string) $input[$sk];
            }
        }
        $cfg['dns_server'] = trim((string) ($cfg['dns_server'] ?? '1.1.1.1')) ?: '1.1.1.1';
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function saveRouterGroup(array $input): array
{
    $id       = trim((string) ($input['id'] ?? ''));
    $name     = trim((string) ($input['name'] ?? ''));
    $type     = strtolower(trim((string) ($input['type'] ?? 'failover')));
    $fallback = trim((string) ($input['fallback'] ?? 'direct'));
    $members  = $input['members'] ?? [];

    if (!in_array($type, ['failover', 'load_balance'], true)) {
        throw new InvalidArgumentException('Tipo de grupo inválido (usa failover o load_balance)');
    }
    if (!in_array($fallback, ['direct', 'block'], true)) {
        $fallback = 'direct';
    }
    if ($name === '') {
        throw new InvalidArgumentException('El nombre del grupo es obligatorio');
    }
    if (!is_array($members)) {
        $members = [];
    }

    return withDbLock(function () use ($id, $name, $type, $fallback, $members) {
        $tunnels = readDbRaw();
        $validIds = [];
        foreach ($tunnels as $t) {
            $validIds[$t['id']] = true;
        }
        $cleanMembers = [];
        foreach ($members as $m) {
            $m = trim((string) $m);
            if ($m !== '' && isset($validIds[$m]) && !in_array($m, $cleanMembers, true)) {
                $cleanMembers[] = $m;
            }
        }
        if (count($cleanMembers) < 1) {
            throw new InvalidArgumentException('Selecciona al menos un servidor para el grupo');
        }

        $cfg = readRouterConfigRaw();
        if ($id !== '') {
            $found = false;
            foreach ($cfg['groups'] as &$g) {
                if ($g['id'] === $id) {
                    $g['name']     = $name;
                    $g['type']     = $type;
                    $g['members']  = $cleanMembers;
                    $g['fallback'] = $fallback;
                    $found = true;
                    break;
                }
            }
            unset($g);
            if (!$found) {
                throw new RuntimeException('Grupo no encontrado');
            }
        } else {
            $cfg['groups'][] = [
                'id'       => 'grp-' . bin2hex(random_bytes(4)),
                'name'     => $name,
                'type'     => $type,
                'members'  => $cleanMembers,
                'fallback' => $fallback,
            ];
        }
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function deleteRouterGroup(string $groupId): array
{
    return withDbLock(function () use ($groupId) {
        $cfg = readRouterConfigRaw();
        $cfg['groups'] = array_values(array_filter($cfg['groups'] ?? [], fn($g) => ($g['id'] ?? '') !== $groupId));
        if (($cfg['global_target'] ?? '') === $groupId) {
            $cfg['global_target'] = 'direct';
        }
        foreach ($cfg['rules'] as &$r) {
            if (($r['target'] ?? '') === $groupId) {
                $r['target'] = 'direct';
                $r['enabled'] = false;
            }
        }
        unset($r);
        $cfg['updated_at'] = date('c');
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

    if (!in_array($matchType, ['domain', 'full', 'keyword', 'ip', 'clash'], true)) {
        throw new InvalidArgumentException('Tipo de regla inválido');
    }
    $patterns = parseRulePatterns($rawPat, $matchType);
    if ($name === '') {
        $name = $patterns[0] . (count($patterns) > 1 ? ' (+' . (count($patterns) - 1) . ')' : '');
    }

    return withDbLock(function () use ($id, $name, $matchType, $enabled, $target, $patterns) {
        $tunnels = readDbRaw();
        $cfg = readRouterConfigRaw();
        $target = validateRouterTarget($target, $tunnels, $cfg['groups'] ?? []);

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

        $cfg['rules'] = sortRouterRules($cfg['rules']);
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
        $cfg['rules'] = sortRouterRules($cfg['rules']);
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function setRouterRuleTarget(string $ruleId, string $target): array
{
    return withDbLock(function () use ($ruleId, $target) {
        $tunnels = readDbRaw();
        $cfg = readRouterConfigRaw();
        $target = validateRouterTarget($target, $tunnels, $cfg['groups'] ?? []);
        $found = false;
        foreach ($cfg['rules'] as &$r) {
            if ($r['id'] === $ruleId) {
                $r['target'] = $target;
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
        $rules = sortRouterRules($cfg['rules']);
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
        if (
            $swap >= 0 &&
            $swap < count($rules) &&
            !empty($rules[$idx]['enabled']) === !empty($rules[$swap]['enabled'])
        ) {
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

function routerBalancerTag(string $groupId): string
{
    return 'bal_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $groupId);
}

function buildRouterXrayConfig(array $router): array
{
    $tunnels = loadTunnels();
    $tunnelsById = [];
    foreach ($tunnels as $t) {
        $tunnelsById[$t['id']] = $t;
    }

    $groupsById = [];
    foreach ($router['groups'] ?? [] as $g) {
        $validMembers = [];
        foreach ($g['members'] ?? [] as $mid) {
            if (isset($tunnelsById[$mid])) {
                $validMembers[] = $mid;
            }
        }
        if ($validMembers) {
            $g['members'] = $validMembers;
            $groupsById[$g['id']] = $g;
        }
    }

    $proxyMode = $router['proxy_mode'] ?? 'rule';
    $globalTarget = (string) ($router['global_target'] ?? 'direct');
    $usedTunnelIds = [];
    $usedGroupIds = [];

    $resolveFieldTarget = function (string $target) use ($tunnelsById, $groupsById, &$usedTunnelIds, &$usedGroupIds): array {
        if (isset($groupsById[$target])) {
            $usedGroupIds[$target] = true;
            foreach ($groupsById[$target]['members'] as $mid) {
                $usedTunnelIds[$mid] = true;
            }
            return ['balancerTag' => routerBalancerTag($target)];
        }
        if (isset($tunnelsById[$target])) {
            $usedTunnelIds[$target] = true;
        }
        return ['outboundTag' => routerOutboundTag($target, $tunnelsById)];
    };

    $apiPort = (int) ($router['api_port'] ?? SOCKS_XRAY_API_PORT);
    $tunnelIdByName = [];
    foreach ($tunnels as $t) {
        $tunnelIdByName[strtolower(trim((string) $t['name']))] = $t['id'];
    }
    $groupIdByName = [];
    foreach ($groupsById as $gid => $g) {
        $groupIdByName[strtolower(trim((string) $g['name']))] = $gid;
    }
    $resolveNamedTarget = function (string $ref) use ($globalTarget, $tunnelsById, $groupsById, $tunnelIdByName, $groupIdByName): string {
        $ref = trim($ref);
        $lk = strtolower($ref);
        if ($lk === 'direct' || $lk === 'directo') return 'direct';
        if ($lk === 'block' || $lk === 'reject' || $lk === 'bloquear') return 'block';
        if ($lk === 'proxy') return $globalTarget;
        if (isset($groupsById[$ref]) || isset($tunnelsById[$ref])) return $ref;
        if (isset($groupIdByName[$lk])) return $groupIdByName[$lk];
        if (isset($tunnelIdByName[$lk])) return $tunnelIdByName[$lk];
        return 'direct';
    };

    $xrayRules = [
        [
            'type'        => 'field',
            'inboundTag'  => ['api'],
            'outboundTag' => 'api',
        ],
    ];
    if (!empty($router['bypass_lan']) && $proxyMode !== 'direct') {
        $xrayRules[] = [
            'type'        => 'field',
            'ip'          => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'],
            'outboundTag' => 'direct',
        ];
    }
    $wanBlackIps = trim((string) ($router['wan_ac_black_ips'] ?? ''));
    if ($wanBlackIps !== '' && $proxyMode !== 'direct') {
        $bIps = [];
        foreach (preg_split('/[\r\n,;]+/', $wanBlackIps) ?: [] as $ipLine) {
            $ipClean = trim($ipLine);
            if ($ipClean !== '') $bIps[] = $ipClean;
        }
        if ($bIps) {
            $xrayRules[] = ['type' => 'field', 'ip' => $bIps, 'outboundTag' => 'direct'];
        }
    }
    $wanBlackPorts = trim((string) ($router['wan_ac_black_ports'] ?? ''));
    if ($wanBlackPorts !== '' && $proxyMode !== 'direct') {
        $pClean = implode(',', array_values(array_filter(array_map('trim', preg_split('/[\s,;]+/', $wanBlackPorts) ?: []))));
        if ($pClean !== '') {
            $xrayRules[] = ['type' => 'field', 'port' => $pClean, 'outboundTag' => 'direct'];
        }
    }
    if (!empty($router['disable_quic']) && $proxyMode !== 'direct') {
        $xrayRules[] = [
            'type'        => 'field',
            'network'     => 'udp',
            'port'        => '443',
            'outboundTag' => 'block',
        ];
    }
    $customDnsBypass = trim((string) ($router['custom_dns_bypass'] ?? ''));
    if ($customDnsBypass !== '' && $proxyMode !== 'direct') {
        $bDoms = [];
        foreach (preg_split('/[\r\n,;]+/', $customDnsBypass) ?: [] as $ln) {
            $d = strtolower(ltrim(trim($ln), '.'));
            if ($d !== '' && preg_match('/^[a-z0-9._-]+$/', $d)) {
                $bDoms[] = 'domain:' . $d;
            }
        }
        if ($bDoms) {
            $xrayRules[] = ['type' => 'field', 'domain' => $bDoms, 'outboundTag' => 'direct'];
        }
    }

    if ($proxyMode === 'rule') {
        $overwriteRaw = trim((string) ($router['overwrite_rules'] ?? ''));
        if ($overwriteRaw !== '') {
            foreach (preg_split('/\r?\n/', $overwriteRaw) ?: [] as $rawLn) {
                $ln = ltrim(trim($rawLn), '- ');
                if ($ln === '' || str_starts_with($ln, '#')) continue;
                $parts = array_map('trim', explode(',', $ln));
                if (count($parts) < 3) continue;
                $kind = strtoupper($parts[0]);
                $val  = $parts[1];
                $dest = $resolveFieldTarget($resolveNamedTarget($parts[2]));
                if ($kind === 'DOMAIN') {
                    $xrayRules[] = array_merge(['type' => 'field', 'domain' => ['full:' . strtolower($val)]], $dest);
                } elseif ($kind === 'DOMAIN-SUFFIX') {
                    $xrayRules[] = array_merge(['type' => 'field', 'domain' => ['domain:' . strtolower($val)]], $dest);
                } elseif ($kind === 'DOMAIN-KEYWORD') {
                    $xrayRules[] = array_merge(['type' => 'field', 'domain' => ['keyword:' . strtolower($val)]], $dest);
                } elseif ($kind === 'IP-CIDR' || $kind === 'IP-CIDR6') {
                    $xrayRules[] = array_merge(['type' => 'field', 'ip' => [$val]], $dest);
                } elseif ($kind === 'DST-PORT') {
                    $xrayRules[] = array_merge(['type' => 'field', 'port' => $val], $dest);
                }
            }
        }
        foreach ($router['rules'] ?? [] as $r) {
            if (empty($r['enabled'])) {
                continue;
            }
            $patterns = $r['patterns'] ?? [];
            if (!$patterns) {
                continue;
            }
            $dest = $resolveFieldTarget((string) ($r['target'] ?? 'direct'));
            $mt = $r['match_type'] ?? 'domain';

            if ($mt === 'clash') {
                $domains = [];
                $ips     = [];
                $ports   = [];
                foreach ($patterns as $pat) {
                    if (!str_contains($pat, ',')) {
                        $domains[] = 'domain:' . $pat;
                        continue;
                    }
                    [$kind, $val] = explode(',', $pat, 2);
                    $kind = strtoupper(trim($kind));
                    $val  = trim($val);
                    if ($val === '') continue;
                    if ($kind === 'DOMAIN') {
                        $domains[] = 'full:' . $val;
                    } elseif ($kind === 'DOMAIN-SUFFIX') {
                        $domains[] = 'domain:' . $val;
                    } elseif ($kind === 'DOMAIN-KEYWORD') {
                        $domains[] = 'keyword:' . $val;
                    } elseif ($kind === 'IP-CIDR') {
                        $ips[] = $val;
                    } elseif ($kind === 'DST-PORT') {
                        $ports[] = $val;
                    }
                }
                if ($domains) {
                    $xrayRules[] = array_merge(['type' => 'field', 'domain' => array_values($domains)], $dest);
                }
                if ($ips) {
                    $xrayRules[] = array_merge(['type' => 'field', 'ip' => array_values($ips)], $dest);
                }
                if ($ports) {
                    $xrayRules[] = array_merge(['type' => 'field', 'port' => implode(',', $ports)], $dest);
                }
            } elseif ($mt === 'ip') {
                $xrayRules[] = array_merge([
                    'type' => 'field',
                    'ip'   => array_values($patterns),
                ], $dest);
            } else {
                $prefix = match ($mt) {
                    'full'    => 'full:',
                    'keyword' => 'keyword:',
                    default   => 'domain:',
                };
                $domains = array_map(fn($p) => $prefix . $p, $patterns);
                $xrayRules[] = array_merge([
                    'type'   => 'field',
                    'domain' => array_values($domains),
                ], $dest);
            }
        }
        $xrayRules[] = array_merge([
            'type'    => 'field',
            'network' => 'tcp,udp',
        ], $resolveFieldTarget($globalTarget));
    } elseif ($proxyMode === 'global') {
        $xrayRules[] = array_merge([
            'type'    => 'field',
            'network' => 'tcp,udp',
        ], $resolveFieldTarget($globalTarget));
    } else {
        $xrayRules[] = [
            'type'        => 'field',
            'network'     => 'tcp,udp',
            'outboundTag' => 'direct',
        ];
    }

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

    $defaultTag = $proxyMode === 'direct'
        ? 'direct'
        : (isset($tunnelsById[$globalTarget]) || $globalTarget === 'block' ? routerOutboundTag($globalTarget, $tunnelsById) : 'direct');
    $orderedOutbounds = [];
    if (isset($outboundsMap[$defaultTag])) {
        $orderedOutbounds[] = $outboundsMap[$defaultTag];
        unset($outboundsMap[$defaultTag]);
    }
    foreach ($outboundsMap as $ob) {
        $orderedOutbounds[] = $ob;
    }

    $balancers = [];
    $observedTags = [];
    foreach (array_keys($usedGroupIds) as $gid) {
        $g = $groupsById[$gid];
        $sel = array_map(fn($mid) => routerOutboundTag($mid, $tunnelsById), $g['members']);
        $isLb = ($g['type'] ?? 'failover') === 'load_balance';
        $bal = [
            'tag'      => routerBalancerTag($gid),
            'selector' => $sel,
            'strategy' => ['type' => $isLb ? 'roundRobin' : 'leastPing'],
        ];
        if (!$isLb) {
            $bal['fallbackTag'] = ($g['fallback'] ?? 'direct') === 'block' ? 'block' : 'direct';
            foreach ($sel as $st) {
                $observedTags[$st] = true;
            }
        }
        $balancers[] = $bal;
    }

    $snifferEnabled = array_key_exists('sniffer', $router) ? !empty($router['sniffer']) : true;
    $sniffCfg = $snifferEnabled
        ? ['enabled' => true, 'destOverride' => ['http', 'tls', 'quic'], 'routeOnly' => false]
        : ['enabled' => false];

    $udpEnabled = array_key_exists('udp_proxy', $router) ? !empty($router['udp_proxy']) : true;
    $authUser = trim((string) ($router['proxy_auth_user'] ?? ''));
    $authPass = (string) ($router['proxy_auth_pass'] ?? '');
    $hasAuth  = ($authUser !== '' && $authPass !== '');
    $socksSettings = ['udp' => $udpEnabled];
    if ($hasAuth) {
        $socksSettings['auth'] = 'password';
        $socksSettings['accounts'] = [['user' => $authUser, 'pass' => $authPass]];
    }

    $inbounds = [[
        'tag'      => 'socks-in',
        'listen'   => $router['listen_host'],
        'port'     => (int) $router['socks_port'],
        'protocol' => 'socks',
        'settings' => $socksSettings,
        'sniffing' => $sniffCfg,
    ]];
    if ((int) ($router['http_port'] ?? 0) > 0) {
        $httpIn = [
            'tag'      => 'http-in',
            'listen'   => $router['listen_host'],
            'port'     => (int) $router['http_port'],
            'protocol' => 'http',
            'sniffing' => $sniffCfg,
        ];
        if ($hasAuth) {
            $httpIn['settings'] = ['accounts' => [['user' => $authUser, 'pass' => $authPass]]];
        }
        $inbounds[] = $httpIn;
    }

    $routing = [
        'domainStrategy' => 'AsIs',
        'rules'          => $xrayRules,
    ];
    if ($balancers) {
        $routing['balancers'] = $balancers;
    }

    $apiServices = ['StatsService', 'RoutingService'];
    if ($observedTags) {
        $apiServices[] = 'ObservatoryService';
    }
    $logLevel = strtolower(trim((string) ($router['log_level'] ?? 'warning')));
    if (!in_array($logLevel, ['debug', 'info', 'warning', 'error', 'none'], true)) {
        $logLevel = 'warning';
    }
    $dnsServer = trim((string) ($router['dns_server'] ?? '1.1.1.1')) ?: '1.1.1.1';
    $dnsBlock = ['servers' => [$dnsServer]];
    $customHostsRaw = trim((string) ($router['custom_hosts'] ?? ''));
    if ($customHostsRaw !== '') {
        $hostsMap = [];
        foreach (preg_split('/\r?\n/', $customHostsRaw) ?: [] as $hline) {
            $hline = trim(preg_replace('/#.*$/', '', $hline) ?? '');
            if ($hline === '') continue;
            $parts = preg_split('/[\s:=]+/', $hline);
            if (count($parts) >= 2) {
                if (filter_var($parts[0], FILTER_VALIDATE_IP)) {
                    $hostsMap[strtolower($parts[1])] = $parts[0];
                } elseif (filter_var($parts[1], FILTER_VALIDATE_IP)) {
                    $hostsMap[strtolower($parts[0])] = $parts[1];
                }
            }
        }
        if ($hostsMap) {
            $dnsBlock['hosts'] = $hostsMap;
        }
    }

    $cfg = [
        'log'       => ['loglevel' => $logLevel],
        'dns'       => $dnsBlock,
        'stats'     => new stdClass(),
        'api'       => [
            'tag'      => 'api',
            'listen'   => '127.0.0.1:' . $apiPort,
            'services' => $apiServices,
        ],
        'policy'    => [
            'system' => [
                'statsInboundUplink'    => true,
                'statsInboundDownlink'  => true,
                'statsOutboundUplink'   => true,
                'statsOutboundDownlink' => true,
            ],
        ],
        'inbounds'  => $inbounds,
        'outbounds' => $orderedOutbounds,
        'routing'   => $routing,
    ];
    if ($observedTags) {
        $probeUrl = trim((string) ($router['urltest_url'] ?? ''));
        if ($probeUrl === '' || $probeUrl === '0') {
            $probeUrl = 'https://www.gstatic.com/generate_204';
        }
        $probeSec = max(10, (int) ($router['urltest_interval'] ?? 30));
        $cfg['observatory'] = [
            'subjectSelector' => array_keys($observedTags),
            'probeURL'        => $probeUrl,
            'probeInterval'   => $probeSec . 's',
        ];
    }
    return $cfg;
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
    $proxyMode = $router['proxy_mode'] ?? 'rule';
    if ($proxyMode === 'direct') {
        return [
            'matched'    => false,
            'rule_id'    => null,
            'rule_name'  => 'Modo Direct',
            'pattern'    => '*',
            'match_type' => 'direct',
            'target'     => 'direct',
        ];
    }
    if ($proxyMode === 'global') {
        return [
            'matched'    => false,
            'rule_id'    => null,
            'rule_name'  => 'Modo Global',
            'pattern'    => '*',
            'match_type' => 'global',
            'target'     => $router['global_target'] ?? 'direct',
        ];
    }

    $host = strtolower(trim((string) parse_url($url, PHP_URL_HOST), '[]'));
    $port = (int) (parse_url($url, PHP_URL_PORT) ?: (str_starts_with(strtolower($url), 'https://') ? 443 : 80));
    $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;

    foreach ($router['rules'] ?? [] as $r) {
        if (empty($r['enabled'])) {
            continue;
        }
        $mt = $r['match_type'] ?? 'domain';
        foreach ($r['patterns'] ?? [] as $pat) {
            $hit = false;
            if ($mt === 'clash') {
                if (str_contains($pat, ',')) {
                    [$kind, $val] = explode(',', $pat, 2);
                    $kind = strtoupper(trim($kind));
                    $val = strtolower(trim($val));
                    if ($kind === 'IP-CIDR') {
                        $hit = $isIp && ipInCidr($host, $val);
                    } elseif ($kind === 'DST-PORT') {
                        if (str_contains($val, '-')) {
                            [$pMin, $pMax] = array_map('intval', explode('-', $val, 2));
                            $hit = ($port >= $pMin && $port <= $pMax);
                        } else {
                            $hit = ($port === (int) $val);
                        }
                    } elseif (!$isIp && $host !== '') {
                        if ($kind === 'DOMAIN') {
                            $hit = ($host === $val);
                        } elseif ($kind === 'DOMAIN-KEYWORD') {
                            $hit = str_contains($host, $val);
                        } elseif ($kind === 'DOMAIN-SUFFIX') {
                            $hit = ($host === $val || str_ends_with($host, '.' . $val));
                        }
                    }
                } elseif (!$isIp && $host !== '') {
                    $hit = ($host === $pat || str_ends_with($host, '.' . $pat));
                }
            } elseif ($mt === 'ip') {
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

function getXrayCoreVersion(): string
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    if (!is_executable(SOCKS_XRAY_BIN)) {
        return $cached = 'no encontrado';
    }
    $out = [];
    @exec(escapeshellarg(SOCKS_XRAY_BIN) . ' version 2>/dev/null', $out);
    if ($out && preg_match('/Xray\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/', $out[0], $m)) {
        return $cached = 'Xray ' . $m[1];
    }
    return $cached = 'Xray';
}

function readGuardedJsonFile(string $file): ?array
{
    if (!file_exists($file)) {
        return null;
    }
    $raw = @file_get_contents($file);
    if ($raw === false) {
        return null;
    }
    $pos = strpos($raw, "\n");
    $json = $pos !== false ? substr($raw, $pos + 1) : $raw;
    $data = json_decode($json, true);
    return is_array($data) ? $data : null;
}

function queryXrayTrafficStats(int $apiPort): array
{
    $upTotal = 0;
    $downTotal = 0;
    $perTag = [];
    if ($apiPort <= 0 || !is_executable(SOCKS_XRAY_BIN)) {
        return ['ok' => false, 'up_total' => 0, 'down_total' => 0, 'per_tag' => []];
    }
    $cmd = sprintf(
        '%s api statsquery --server=127.0.0.1:%d -t 1 2>/dev/null',
        escapeshellarg(SOCKS_XRAY_BIN),
        $apiPort
    );
    $out = [];
    $rc = 0;
    @exec($cmd, $out, $rc);
    if ($rc !== 0 || !$out) {
        return ['ok' => false, 'up_total' => 0, 'down_total' => 0, 'per_tag' => []];
    }
    $data = json_decode(implode("\n", $out), true);
    if (!is_array($data) || !isset($data['stat']) || !is_array($data['stat'])) {
        return ['ok' => false, 'up_total' => 0, 'down_total' => 0, 'per_tag' => []];
    }
    foreach ($data['stat'] as $row) {
        $name = (string) ($row['name'] ?? '');
        $val  = (int) ($row['value'] ?? 0);
        if (!preg_match('/^(inbound|outbound)>>>([^>]+)>>>traffic>>>(uplink|downlink)$/', $name, $m)) {
            continue;
        }
        $kind = $m[1];
        $tag  = $m[2];
        $dir  = $m[3];
        if ($kind === 'inbound' && ($tag === 'socks-in' || $tag === 'http-in')) {
            if ($dir === 'uplink') {
                $upTotal += $val;
            } else {
                $downTotal += $val;
            }
        } elseif ($kind === 'outbound') {
            if (!isset($perTag[$tag])) {
                $perTag[$tag] = ['up' => 0, 'down' => 0];
            }
            $perTag[$tag][$dir === 'uplink' ? 'up' : 'down'] += $val;
        }
    }
    return ['ok' => true, 'up_total' => $upTotal, 'down_total' => $downTotal, 'per_tag' => $perTag];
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

    $ramMb = null;
    $procTicks = null;
    if ($status === 'running' && $procPid) {
        if (is_readable("/proc/{$procPid}/status")) {
            $stContent = @file_get_contents("/proc/{$procPid}/status");
            if ($stContent !== false && preg_match('/VmRSS:\s+(\d+)\s+kB/', $stContent, $m)) {
                $ramMb = round(((int) $m[1]) / 1024, 1);
            }
        }
        if (is_readable("/proc/{$procPid}/stat")) {
            $statRaw = @file_get_contents("/proc/{$procPid}/stat");
            if ($statRaw !== false && preg_match('/\)\s+\S+\s+(.*)$/', $statRaw, $m)) {
                $fields = preg_split('/\s+/', trim($m[1]));
                if (count($fields) >= 13) {
                    $procTicks = (int) $fields[11] + (int) $fields[12];
                }
            }
        }
    }

    $activeConns = 0;
    if ($status === 'running' && is_readable('/proc/net/tcp')) {
        $ipHex = sprintf('%08X', ip2long($router['listen_host']) ?: 0x7f000001);
        $ipParts = str_split($ipHex, 2);
        $leIp = implode('', array_reverse($ipParts));
        $portHexes = [strtoupper(sprintf('%04x', (int) $router['socks_port']))];
        if ($httpPort > 0) {
            $portHexes[] = strtoupper(sprintf('%04x', $httpPort));
        }
        $tcpRaw = @file('/proc/net/tcp', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (is_array($tcpRaw)) {
            foreach ($tcpRaw as $idx => $line) {
                if ($idx === 0) continue;
                $cols = preg_split('/\s+/', trim($line));
                if (count($cols) >= 4 && $cols[3] === '01') {
                    [$lAddr, $lPort] = explode(':', $cols[1]);
                    if (strcasecmp($lAddr, $leIp) === 0 && in_array(strtoupper($lPort), $portHexes, true)) {
                        $activeConns++;
                    }
                }
            }
        }
    }

    $netCount = 0;
    foreach ($logs as $ln) {
        if (str_contains($ln, ' accepted ')) {
            $netCount++;
        }
    }
    $loadAvg = function_exists('sys_getloadavg') ? round((float) (sys_getloadavg()[0] ?? 0), 2) : null;

    $upTotal = 0;
    $downTotal = 0;
    $upBps = 0;
    $downBps = 0;
    $cpuPct = 0.0;
    $perTag = [];
    if ($status === 'running') {
        $apiPort = (int) ($router['api_port'] ?? SOCKS_XRAY_API_PORT);
        $stats = queryXrayTrafficStats($apiPort);
        if ($stats['ok']) {
            $upTotal = $stats['up_total'];
            $downTotal = $stats['down_total'];
            $perTag = $stats['per_tag'];
        }
        $now = microtime(true);
        $prev = readGuardedJsonFile(SOCKS_ROUTER_STATS_FILE);
        if (is_array($prev) && ($prev['pid'] ?? 0) === $procPid) {
            $dt = max(0.25, $now - (float) ($prev['ts'] ?? $now));
            if ($stats['ok']) {
                $upBps   = (int) max(0, round(($upTotal - (int) ($prev['up_total'] ?? 0)) / $dt));
                $downBps = (int) max(0, round(($downTotal - (int) ($prev['down_total'] ?? 0)) / $dt));
            }
            if ($procTicks !== null && isset($prev['proc_ticks'])) {
                $dTicks = max(0, $procTicks - (int) $prev['proc_ticks']);
                $cpuPct = round(min(100.0, ($dTicks / 100.0 / $dt) * 100.0), 1);
            }
        }
        writeGuardedJson(SOCKS_ROUTER_STATS_FILE, [
            'pid'        => $procPid,
            'ts'         => $now,
            'up_total'   => $upTotal,
            'down_total' => $downTotal,
            'proc_ticks' => $procTicks,
        ]);
    }

    return [
        'status'       => $status,
        'runner_pid'   => $runnerAlive ? $runnerPid : null,
        'proc_pid'     => $procAlive ? $procPid : null,
        'socks_open'   => $socksOpen,
        'http_open'    => $httpOpen,
        'uptime'       => $uptime,
        'last_log'     => $lastLog,
        'ram_mb'       => $ramMb,
        'cpu_pct'      => $cpuPct,
        'active_conns' => $activeConns,
        'net_count'    => $netCount,
        'load_avg'     => $loadAvg,
        'up_bps'       => $upBps,
        'down_bps'     => $downBps,
        'up_total'     => $upTotal,
        'down_total'   => $downTotal,
        'per_tag'      => $perTag,
        'xray_version' => getXrayCoreVersion(),
        'oc_version'   => SOCKS_OC_MOD_VERSION,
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

function clashBridgePidFile(): string
{
    return SOCKS_DATA_DIR . '/clash_bridge.pid';
}

function stopClashBridge(): void
{
    $pid = readPidFile(clashBridgePidFile());
    if ($pid) {
        killPidTree($pid);
    }
    clearPidFile(clashBridgePidFile());
}

function ensureClashBridgeRunning(?array $router = null): bool
{
    $router = $router ?? loadRouterConfig();
    $host = (string) ($router['listen_host'] ?: '127.0.0.1');
    $cnPort = (int) ($router['cn_port'] ?? 9090);
    $pid = readPidFile(clashBridgePidFile());
    if (isPidAlive($pid) && isPortListening($host, $cnPort)) {
        return true;
    }
    stopClashBridge();
    $bridge = __DIR__ . '/clash_bridge.py';
    if (!file_exists($bridge)) {
        return false;
    }
    $cmd = sprintf('setsid nohup /usr/bin/python3 %s >/dev/null 2>&1 < /dev/null &', escapeshellarg($bridge));
    exec($cmd);
    $dl = microtime(true) + 1.5;
    while (microtime(true) < $dl) {
        if (isPortListening($host, $cnPort)) {
            return true;
        }
        usleep(80_000);
    }
    return isPortListening($host, $cnPort);
}

function stopRouter(bool $keepBridge = false): void
{
    setRouterDesiredState('stopped');
    $procPid   = readPidFile(sshPidFile(SOCKS_ROUTER_ID));
    $runnerPid = readPidFile(runnerPidFile(SOCKS_ROUTER_ID));

    killPidTree($procPid);
    killPidTree($runnerPid);
    if (!$keepBridge) {
        stopClashBridge();
    }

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
    stopRouter(true);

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

    ensureClashBridgeRunning($router);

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

function clearRouterNetworkLogs(): void
{
    $file = logFile(SOCKS_ROUTER_ID);
    ensureDataDir();
    file_put_contents($file, SOCKS_PHP_GUARD, LOCK_EX);
    @chmod($file, 0660);
}

function getRouterNetworkEvents(int $limit = 150): array
{
    $lines = readTunnelLogs(SOCKS_ROUTER_ID);
    $router = loadRouterConfig();
    $tunnelsById = [];
    foreach (loadTunnels() as $t) {
        $tunnelsById[$t['id']] = $t;
    }
    $groupsById = [];
    foreach ($router['groups'] ?? [] as $g) {
        $groupsById[$g['id']] = $g;
    }
    $targetContains = function (string $ruleTarget, string $actualTarget) use ($groupsById): bool {
        if ($ruleTarget === $actualTarget) {
            return true;
        }
        if (isset($groupsById[$ruleTarget])) {
            return in_array($actualTarget, $groupsById[$ruleTarget]['members'] ?? [], true);
        }
        return false;
    };

    $events = [];
    $byServer = [];
    $byRule = [];

    foreach (array_reverse($lines) as $line) {
        if (!preg_match('/^\[[^\]]+\]\s+ROUTER:\s+(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+from\s+(?:(tcp|udp):)?([^\s]+)\s+accepted\s+(?:(tcp|udp):|\/\/)?([^\s]+):(\d+)\s+\[([^\]]+)\]/i', $line, $m)) {
            continue;
        }
        $tsStr  = str_replace('/', '-', $m[1]);
        $proto  = $m[4] !== '' ? strtoupper($m[4]) : 'HTTP';
        $client = $m[3];
        $host   = trim($m[5], '[]');
        $port   = (int) $m[6];
        $tag    = $m[7];

        if ($tag === 'direct') {
            $target = 'direct';
            $serverName = 'Directo (sin proxy)';
        } elseif ($tag === 'block') {
            $target = 'block';
            $serverName = 'Bloqueado';
        } elseif (str_starts_with($tag, 'tun_')) {
            $target = substr($tag, 4);
            $serverName = $tunnelsById[$target]['name'] ?? $target;
        } else {
            $target = $tag;
            $serverName = $tag;
        }

        $match = matchRouterRule($router, 'http://' . $host);
        $globalTarget = (string) ($router['global_target'] ?? 'direct');
        if ($target === 'block' && $port === 443 && $proto === 'UDP' && !empty($router['disable_quic'])) {
            $ruleName = 'Disable QUIC (UDP:443)';
            $ruleType = 'quic';
        } elseif ($targetContains((string) ($match['target'] ?? ''), $target)) {
            $ruleName = $match['rule_name'];
            if (isset($groupsById[$match['target'] ?? ''])) {
                $ruleName .= ' (' . $groupsById[$match['target']]['name'] . ')';
            }
            $ruleType = $match['match_type'];
        } elseif ($targetContains($globalTarget, $target)) {
            $ruleName = 'Regla Global';
            if (isset($groupsById[$globalTarget])) {
                $ruleName .= ' (' . $groupsById[$globalTarget]['name'] . ')';
            }
            $ruleType = 'global';
        } else {
            $ruleName = 'Regla previa';
            $ruleType = 'prev';
        }

        if (!isset($byServer[$target])) {
            $byServer[$target] = ['target' => $target, 'name' => $serverName, 'count' => 0];
        }
        $byServer[$target]['count']++;
        $byRule[$ruleName] = ($byRule[$ruleName] ?? 0) + 1;

        $events[] = [
            'time'        => substr($tsStr, 11),
            'datetime'    => $tsStr,
            'proto'       => $proto,
            'client'      => $client,
            'host'        => $host,
            'port'        => $port,
            'target'      => $target,
            'server_name' => $serverName,
            'rule_name'   => $ruleName,
            'rule_type'   => $ruleType,
        ];

        if (count($events) >= $limit) {
            break;
        }
    }

    usort($byServer, fn($a, $b) => $b['count'] <=> $a['count']);
    arsort($byRule);

    return [
        'events'    => $events,
        'total'     => count($events),
        'by_server' => array_values($byServer),
        'by_rule'   => $byRule,
    ];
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

function loadRuleProvidersAll(): array
{
    if (!file_exists(SOCKS_RULE_PROVIDERS_FILE)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents(SOCKS_RULE_PROVIDERS_FILE), true);
    return is_array($data) ? $data : [];
}

function loadRuleProvidersMeta(): array
{
    $out = [];
    foreach (loadRuleProvidersAll() as $k => $v) {
        $out[] = [
            'id'             => (string) ($v['id'] ?? $k),
            'emoji'          => (string) ($v['emoji'] ?? ''),
            'name'           => (string) ($v['name'] ?? $k),
            'short_name'     => (string) ($v['short_name'] ?? $v['name'] ?? $k),
            'default_target' => (string) ($v['default_target'] ?? 'failover'),
            'lite'           => !empty($v['lite']),
            'count'          => (int) ($v['count'] ?? count($v['patterns'] ?? [])),
        ];
    }
    return $out;
}

function importRuleProviderRule(string $providerId, string $target = ''): array
{
    $all = loadRuleProvidersAll();
    if (!isset($all[$providerId])) {
        throw new InvalidArgumentException('Rule provider no encontrado: ' . $providerId);
    }
    $prov = $all[$providerId];
    $ruleName = trim(($prov['emoji'] ?? '') . ' ' . ($prov['short_name'] ?? $prov['name'] ?? $providerId));

    return withDbLock(function () use ($prov, $ruleName, $target) {
        $tunnels = readDbRaw();
        $cfg = readRouterConfigRaw();
        if ($target === '') {
            if (($prov['default_target'] ?? '') === 'block') {
                $target = 'block';
            } elseif (!empty($cfg['groups'])) {
                $target = $cfg['groups'][0]['id'];
            } elseif ($tunnels) {
                $target = $tunnels[0]['id'];
            } else {
                $target = 'direct';
            }
        }
        $target = validateRouterTarget($target, $tunnels, $cfg['groups'] ?? []);

        $updated = false;
        foreach ($cfg['rules'] as &$r) {
            if (($r['provider_id'] ?? '') === $prov['id'] || strcasecmp($r['name'] ?? '', $ruleName) === 0) {
                $r['name']       = $ruleName;
                $r['match_type'] = 'clash';
                $r['patterns']   = array_values($prov['patterns'] ?? []);
                $r['target']     = $target;
                $r['enabled']    = true;
                $r['provider_id'] = $prov['id'];
                $updated = true;
                break;
            }
        }
        unset($r);

        if (!$updated) {
            $cfg['rules'][] = [
                'id'          => 'rule-' . bin2hex(random_bytes(4)),
                'name'        => $ruleName,
                'match_type'  => 'clash',
                'patterns'    => array_values($prov['patterns'] ?? []),
                'target'      => $target,
                'enabled'     => true,
                'provider_id' => $prov['id'],
            ];
        }
        $cfg['rules'] = sortRouterRules($cfg['rules']);
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function readProfilesMap(): array
{
    $data = readGuardedJsonFile(SOCKS_PROFILES_FILE);
    return is_array($data) ? $data : [];
}

function listRouterProfiles(): array
{
    $router = loadRouterConfig();
    $profiles = readProfilesMap();
    $list = [];
    foreach ($profiles as $name => $p) {
        $list[] = [
            'name'        => (string) $name,
            'updated_at'  => (string) ($p['updated_at'] ?? ''),
            'rules_count' => count($p['rules'] ?? []),
            'groups_count'=> count($p['groups'] ?? []),
            'active'      => ($router['active_profile'] ?? 'default') === $name,
        ];
    }
    if (!isset($profiles['default'])) {
        array_unshift($list, [
            'name'        => 'default',
            'updated_at'  => (string) ($router['updated_at'] ?? ''),
            'rules_count' => count($router['rules'] ?? []),
            'groups_count'=> count($router['groups'] ?? []),
            'active'      => ($router['active_profile'] ?? 'default') === 'default',
        ]);
    }
    return $list;
}

function saveRouterProfile(string $name, ?array $cfgOverride = null): array
{
    $name = preg_replace('/[^a-zA-Z0-9._-]/', '-', trim($name));
    if ($name === '') {
        throw new InvalidArgumentException('Nombre de perfil inválido');
    }
    return withDbLock(function () use ($name, $cfgOverride) {
        $cfg = $cfgOverride ?? readRouterConfigRaw();
        $cfg['active_profile'] = $name;
        $cfg['updated_at'] = date('c');
        writeRouterConfigRaw($cfg);

        $profiles = readProfilesMap();
        $profiles[$name] = [
            'name'          => $name,
            'proxy_mode'    => $cfg['proxy_mode'] ?? 'rule',
            'sniffer'       => array_key_exists('sniffer', $cfg) ? !empty($cfg['sniffer']) : true,
            'disable_quic'  => !empty($cfg['disable_quic']),
            'global_target' => $cfg['global_target'] ?? 'direct',
            'groups'        => $cfg['groups'] ?? [],
            'rules'         => $cfg['rules'] ?? [],
            'updated_at'    => $cfg['updated_at'],
        ];
        writeGuardedJson(SOCKS_PROFILES_FILE, $profiles);
        return $cfg;
    });
}

function switchRouterProfile(string $name): array
{
    $name = trim($name);
    return withDbLock(function () use ($name) {
        $profiles = readProfilesMap();
        if (!isset($profiles[$name])) {
            throw new RuntimeException("Perfil '{$name}' no encontrado");
        }
        $p = $profiles[$name];
        $tunnels = readDbRaw();
        $validTunnelIds = array_flip(array_map(fn($t) => $t['id'], $tunnels));

        $groups = [];
        $validGroupIds = [];
        foreach ($p['groups'] ?? [] as $g) {
            $members = array_values(array_filter($g['members'] ?? [], fn($m) => isset($validTunnelIds[$m])));
            if ($members) {
                $g['members'] = $members;
                $groups[] = $g;
                $validGroupIds[$g['id']] = true;
            }
        }
        $global = (string) ($p['global_target'] ?? 'direct');
        if ($global !== 'direct' && $global !== 'block' && !isset($validTunnelIds[$global]) && !isset($validGroupIds[$global])) {
            $global = 'direct';
        }
        $rules = [];
        foreach ($p['rules'] ?? [] as $r) {
            $rt = (string) ($r['target'] ?? 'direct');
            if ($rt !== 'direct' && $rt !== 'block' && !isset($validTunnelIds[$rt]) && !isset($validGroupIds[$rt])) {
                $r['target'] = 'direct';
                $r['enabled'] = false;
            }
            $rules[] = $r;
        }

        $cfg = readRouterConfigRaw();
        $cfg['active_profile'] = $name;
        $cfg['proxy_mode']     = $p['proxy_mode'] ?? 'rule';
        $cfg['sniffer']        = array_key_exists('sniffer', $p) ? !empty($p['sniffer']) : true;
        $cfg['disable_quic']   = !empty($p['disable_quic']);
        $cfg['global_target']  = $global;
        $cfg['groups']         = $groups;
        $cfg['rules']          = sortRouterRules($rules);
        $cfg['updated_at']     = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function deleteRouterProfile(string $name): array
{
    $name = trim($name);
    if ($name === '' || $name === 'default') {
        throw new InvalidArgumentException('No se puede eliminar el perfil default');
    }
    return withDbLock(function () use ($name) {
        $profiles = readProfilesMap();
        unset($profiles[$name]);
        writeGuardedJson(SOCKS_PROFILES_FILE, $profiles);
        $cfg = readRouterConfigRaw();
        if (($cfg['active_profile'] ?? '') === $name) {
            $cfg['active_profile'] = 'default';
            $cfg['updated_at'] = date('c');
            writeRouterConfigRaw($cfg);
        }
        return $cfg;
    });
}

function applyReyreProfile(string $templateId): array
{
    if (!in_array($templateId, ['reyre-k', 'reyre-s'], true)) {
        throw new InvalidArgumentException('Plantilla inválida (usa reyre-k o reyre-s)');
    }
    $providers = loadRuleProvidersAll();
    if (!$providers) {
        throw new RuntimeException('Archivo rule_providers.json no encontrado');
    }

    $keys = $templateId === 'reyre-k'
        ? ['reject', 'sosmed', 'ewallet', 'streaming', 'games', 'facebook', 'instagram', 'netflix', 'spotify', 'telegram', 'tiktok', 'vidio', 'whatsapp', 'youtube']
        : ['reject', 's-sosmed', 'ewallet', 's-streaming', 'games'];

    $cfg = withDbLock(function () use ($templateId, $providers, $keys) {
        $tunnels = readDbRaw();
        $cfg = readRouterConfigRaw();

        $allIds = array_values(array_map(fn($t) => $t['id'], $tunnels));
        $groups = [];
        $failoverId = $allIds ? $allIds[0] : 'direct';

        if ($allIds) {
            $failoverId = 'grp-reyre-failover';
            $dualnetId  = 'grp-reyre-dualnet';
            $groups = [
                [
                    'id'       => $failoverId,
                    'name'     => '🔄 Failover',
                    'type'     => 'failover',
                    'members'  => $allIds,
                    'fallback' => 'direct',
                ],
                [
                    'id'       => $dualnetId,
                    'name'     => '🔀 DualNet',
                    'type'     => 'load_balance',
                    'members'  => $allIds,
                    'fallback' => 'direct',
                ],
            ];
        }

        $rules = [];
        foreach ($keys as $k) {
            if (!isset($providers[$k])) {
                continue;
            }
            $prov = $providers[$k];
            $target = ($prov['default_target'] ?? '') === 'block' ? 'block' : $failoverId;
            $labelName = trim(($prov['emoji'] ?? '') . ' ' . ($prov['short_name'] ?? $prov['name'] ?? $k));
            $rules[] = [
                'id'          => 'rule-' . $k,
                'name'        => $labelName,
                'match_type'  => 'clash',
                'patterns'    => array_values($prov['patterns'] ?? []),
                'target'      => $target,
                'enabled'     => true,
                'provider_id' => $k,
            ];
        }

        $cfg['active_profile'] = $templateId;
        $cfg['proxy_mode']     = 'rule';
        $cfg['sniffer']        = true;
        $cfg['disable_quic']   = true;
        $cfg['global_target']  = $failoverId;
        $cfg['groups']         = $groups;
        $cfg['rules']          = sortRouterRules($rules);
        $cfg['updated_at']     = date('c');
        writeRouterConfigRaw($cfg);
        return $cfg;
    });

    return saveRouterProfile($templateId, $cfg);
}

function loadPingCache(): array
{
    $data = readGuardedJsonFile(SOCKS_PING_CACHE_FILE);
    return is_array($data) ? $data : [];
}

function pingAllTunnelsLatency(): array
{
    $tunnels = loadTunnels();
    $mh = curl_multi_init();
    $handles = [];
    $results = [];

    foreach ($tunnels as $t) {
        $id = $t['id'];
        $port = (int) $t['listen_port'];
        $host = (string) $t['listen_host'];
        if (!isPortListening($host, $port)) {
            $results[$id] = ['ok' => false, 'latency_ms' => null, 'http_code' => 0, 'checked_at' => date('c')];
            continue;
        }
        $ch = curl_init('http://www.gstatic.com/generate_204');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_PROXY          => "{$host}:{$port}",
            CURLOPT_PROXYTYPE      => CURLPROXY_SOCKS5_HOSTNAME,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT        => 6,
            CURLOPT_NOBODY         => false,
            CURLOPT_USERAGENT      => 'Mozilla/5.0',
        ]);
        curl_multi_add_handle($mh, $ch);
        $handles[$id] = ['ch' => $ch, 'start' => microtime(true)];
    }

    if ($handles) {
        $running = null;
        do {
            $status = curl_multi_exec($mh, $running);
            if ($running) {
                curl_multi_select($mh, 0.2);
            }
        } while ($running > 0 && $status === CURLM_OK);

        foreach ($handles as $id => $meta) {
            $ch = $meta['ch'];
            $info = curl_getinfo($ch);
            $errno = curl_errno($ch);
            $code = (int) ($info['http_code'] ?? 0);
            $totalMs = (int) round((($info['total_time'] ?? 0) > 0 ? $info['total_time'] : (microtime(true) - $meta['start'])) * 1000);
            $ok = ($errno === 0 && ($code === 204 || ($code >= 200 && $code < 400)));
            $results[$id] = [
                'ok'         => $ok,
                'latency_ms' => $ok ? max(1, $totalMs) : null,
                'http_code'  => $code,
                'checked_at' => date('c'),
            ];
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
    }
    curl_multi_close($mh);

    writeGuardedJson(SOCKS_PING_CACHE_FILE, $results);
    return $results;
}

function getGatewayPublicIpInfo(): array
{
    $router = loadRouterConfig();
    $rt = getRouterRuntime($router);
    if (!$rt['socks_open']) {
        throw new RuntimeException('El Gateway OpenClash no está iniciado');
    }
    $res = testTunnelCurl([
        'listen_host' => $router['listen_host'],
        'listen_port' => $router['socks_port'],
    ], 'https://ipwho.is/');
    if ($res['ok']) {
        $data = json_decode($res['body'], true);
        if (is_array($data) && !empty($data['ip'])) {
            return [
                'ok'         => true,
                'ip'         => (string) $data['ip'],
                'country'    => (string) ($data['country'] ?? ''),
                'code'       => (string) ($data['country_code'] ?? ''),
                'isp'        => (string) ($data['connection']['isp'] ?? $data['connection']['org'] ?? ''),
                'latency_ms' => $res['latency_ms'],
            ];
        }
    }
    $fallback = testTunnelCurl([
        'listen_host' => $router['listen_host'],
        'listen_port' => $router['socks_port'],
    ], 'https://api.ipify.org?format=json');
    $fbData = json_decode($fallback['body'] ?? '', true);
    return [
        'ok'         => !empty($fbData['ip']),
        'ip'         => (string) ($fbData['ip'] ?? ''),
        'country'    => '',
        'code'       => '',
        'isp'        => '',
        'latency_ms' => $fallback['latency_ms'] ?? null,
    ];
}

function buildGatewayPacScript(array $router): string
{
    $host = $router['listen_host'] ?: '127.0.0.1';
    $socks = (int) ($router['socks_port'] ?: 1070);
    $http  = (int) ($router['http_port'] ?? 0);
    $chain = "SOCKS5 {$host}:{$socks}" . ($http > 0 ? "; PROXY {$host}:{$http}" : '') . '; DIRECT';
    return <<<JS
function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      shExpMatch(host, "*.local") ||
      isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") ||
      isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0") ||
      isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0") ||
      isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0")) {
    return "DIRECT";
  }
  return "{$chain}";
}
JS;
}

function closeRouterConnections(): bool
{
    clearRouterNetworkLogs();
    if (file_exists(SOCKS_ROUTER_STATS_FILE)) {
        @unlink(SOCKS_ROUTER_STATS_FILE);
    }
    return reloadRouterIfRunning();
}

function yamlScalarStr($val): string
{
    if (is_bool($val)) {
        return $val ? 'true' : 'false';
    }
    if (is_int($val) || is_float($val)) {
        return (string) $val;
    }
    $s = (string) $val;
    if ($s === '') {
        return '""';
    }
    if (preg_match('/^[a-zA-Z0-9._\/:@-]+$/', $s) && !in_array(strtolower($s), ['true', 'false', 'null', 'yes', 'no'], true)) {
        return $s;
    }
    return '"' . str_replace(['\\', '"', "\n", "\r"], ['\\\\', '\\"', '\\n', '\\r'], $s) . '"';
}

function stripYamlInlineComment(string $line): string
{
    $inSingle = false;
    $inDouble = false;
    $escaped  = false;
    $len = strlen($line);
    for ($i = 0; $i < $len; $i++) {
        $ch = $line[$i];
        if ($escaped) {
            $escaped = false;
            continue;
        }
        if ($inDouble && $ch === '\\') {
            $escaped = true;
            continue;
        }
        if (!$inSingle && $ch === '"') {
            $inDouble = !$inDouble;
        } elseif (!$inDouble && $ch === "'") {
            $inSingle = !$inSingle;
        } elseif (!$inSingle && !$inDouble && $ch === '#') {
            if ($i === 0 || $line[$i - 1] === ' ' || $line[$i - 1] === "\t") {
                return rtrim(substr($line, 0, $i));
            }
        }
    }
    return rtrim($line);
}

function parseYamlScalar(string $raw)
{
    $raw = trim($raw);
    if ($raw === '' || $raw === '~' || strcasecmp($raw, 'null') === 0) {
        return '';
    }
    if (strcasecmp($raw, 'true') === 0) {
        return true;
    }
    if (strcasecmp($raw, 'false') === 0) {
        return false;
    }
    if ($raw === '[]') {
        return [];
    }
    if (preg_match('/^-?\d+$/', $raw)) {
        return (int) $raw;
    }
    if (strlen($raw) >= 2 && $raw[0] === '"' && $raw[strlen($raw) - 1] === '"') {
        return str_replace(['\\n', '\\r', '\\"', '\\\\'], ["\n", "\r", '"', '\\'], substr($raw, 1, -1));
    }
    if (strlen($raw) >= 2 && $raw[0] === "'" && $raw[strlen($raw) - 1] === "'") {
        return str_replace("''", "'", substr($raw, 1, -1));
    }
    return $raw;
}

function splitYamlKeyVal(string $line): ?array
{
    $inSingle = false;
    $inDouble = false;
    $escaped  = false;
    $len = strlen($line);
    for ($i = 0; $i < $len; $i++) {
        $ch = $line[$i];
        if ($escaped) {
            $escaped = false;
            continue;
        }
        if ($inDouble && $ch === '\\') {
            $escaped = true;
            continue;
        }
        if (!$inSingle && $ch === '"') {
            $inDouble = !$inDouble;
        } elseif (!$inDouble && $ch === "'") {
            $inSingle = !$inSingle;
        } elseif (!$inSingle && !$inDouble && $ch === ':') {
            if ($i + 1 === $len || $line[$i + 1] === ' ' || $line[$i + 1] === "\t") {
                $key = trim((string) parseYamlScalar(substr($line, 0, $i)));
                $rest = ltrim(substr($line, $i + 1));
                return [$key, $rest];
            }
        }
    }
    return null;
}

function nextNonEmptyYamlLine(array $lines, int $idx): ?array
{
    $total = count($lines);
    while ($idx < $total) {
        $raw = $lines[$idx];
        $clean = stripYamlInlineComment($raw);
        $trimmed = ltrim($clean, ' ');
        if ($trimmed !== '') {
            $indent = strlen($clean) - strlen($trimmed);
            return [$idx, $indent, $trimmed];
        }
        $idx++;
    }
    return null;
}

function parseYamlBlock(array $lines, int &$idx, int $expectedIndent)
{
    $peek = nextNonEmptyYamlLine($lines, $idx);
    if ($peek === null) {
        return [];
    }
    [$firstIdx, $firstIndent, $firstTrim] = $peek;
    $idx = $firstIdx;
    if ($firstIndent < $expectedIndent) {
        return [];
    }

    $isList = ($firstTrim === '-' || str_starts_with($firstTrim, '- '));
    if ($isList) {
        $list = [];
        while (($cur = nextNonEmptyYamlLine($lines, $idx)) !== null) {
            [$curIdx, $curIndent, $curTrim] = $cur;
            if ($curIndent < $firstIndent || ($curIndent === $firstIndent && $curTrim !== '-' && !str_starts_with($curTrim, '- '))) {
                break;
            }
            if ($curIndent > $firstIndent) {
                throw new InvalidArgumentException('Indentación YAML inválida en la línea ' . ($curIdx + 1));
            }
            $idx = $curIdx + 1;
            $rest = $curTrim === '-' ? '' : ltrim(substr($curTrim, 1));
            $kv = $rest !== '' ? splitYamlKeyVal($rest) : null;
            if ($kv !== null) {
                $item = [];
                $itemIndent = $curIndent + 2;
                [$k, $vRaw] = $kv;
                if ($vRaw === '') {
                    $nxt = nextNonEmptyYamlLine($lines, $idx);
                    if ($nxt !== null && ($nxt[1] > $itemIndent || ($nxt[1] === $itemIndent && ($nxt[2] === '-' || str_starts_with($nxt[2], '- '))))) {
                        $item[$k] = parseYamlBlock($lines, $idx, $nxt[1]);
                    } else {
                        $item[$k] = [];
                    }
                } else {
                    $item[$k] = parseYamlScalar($vRaw);
                }
                while (($nxt = nextNonEmptyYamlLine($lines, $idx)) !== null) {
                    [$nIdx, $nIndent, $nTrim] = $nxt;
                    if ($nIndent < $itemIndent || ($nIndent === $firstIndent && ($nTrim === '-' || str_starts_with($nTrim, '- ')))) {
                        break;
                    }
                    $nKv = splitYamlKeyVal($nTrim);
                    if ($nKv === null) {
                        throw new InvalidArgumentException('Se esperaba clave YAML válida en la línea ' . ($nIdx + 1));
                    }
                    $idx = $nIdx + 1;
                    [$nk, $nvRaw] = $nKv;
                    if ($nvRaw === '') {
                        $sub = nextNonEmptyYamlLine($lines, $idx);
                        if ($sub !== null && ($sub[1] > $nIndent || ($sub[1] === $nIndent && ($sub[2] === '-' || str_starts_with($sub[2], '- '))))) {
                            $item[$nk] = parseYamlBlock($lines, $idx, $sub[1]);
                        } else {
                            $item[$nk] = [];
                        }
                    } else {
                        $item[$nk] = parseYamlScalar($nvRaw);
                    }
                }
                $list[] = $item;
            } elseif ($rest === '') {
                $sub = nextNonEmptyYamlLine($lines, $idx);
                if ($sub !== null && $sub[1] > $curIndent) {
                    $list[] = parseYamlBlock($lines, $idx, $sub[1]);
                } else {
                    $list[] = '';
                }
            } else {
                $list[] = parseYamlScalar($rest);
            }
        }
        return $list;
    }

    $map = [];
    while (($cur = nextNonEmptyYamlLine($lines, $idx)) !== null) {
        [$curIdx, $curIndent, $curTrim] = $cur;
        if ($curIndent < $firstIndent || $curTrim === '-' || str_starts_with($curTrim, '- ')) {
            break;
        }
        if ($curIndent > $firstIndent) {
            throw new InvalidArgumentException('Indentación YAML inesperada en la línea ' . ($curIdx + 1));
        }
        $kv = splitYamlKeyVal($curTrim);
        if ($kv === null) {
            throw new InvalidArgumentException('Sintaxis YAML inválida en la línea ' . ($curIdx + 1) . ": {$curTrim}");
        }
        $idx = $curIdx + 1;
        [$k, $vRaw] = $kv;
        if ($vRaw === '') {
            $nxt = nextNonEmptyYamlLine($lines, $idx);
            if ($nxt !== null && ($nxt[1] > $curIndent || ($nxt[1] === $curIndent && ($nxt[2] === '-' || str_starts_with($nxt[2], '- '))))) {
                $map[$k] = parseYamlBlock($lines, $idx, $nxt[1]);
            } else {
                $map[$k] = [];
            }
        } else {
            $map[$k] = parseYamlScalar($vRaw);
        }
    }
    return $map;
}

function parseSimpleYaml(string $yamlText): array
{
    $yamlText = str_replace(["\r\n", "\r"], "\n", $yamlText);
    $lines = explode("\n", $yamlText);
    $idx = 0;
    $res = parseYamlBlock($lines, $idx, 0);
    return is_array($res) ? $res : [];
}

function exportOpenClashYaml(string $scope = 'full'): string
{
    $router  = loadRouterConfig();
    $tunnels = loadTunnels();
    $tById = [];
    foreach ($tunnels as $t) {
        $tById[$t['id']] = $t;
    }
    $gById = [];
    foreach ($router['groups'] ?? [] as $g) {
        $gById[$g['id']] = $g;
    }

    $lines = [
        '# OpenClash Mod YAML (' . ($router['active_profile'] ?? 'default') . ') — Editable para Servidores y Reglas',
    ];

    if ($scope === 'full' || $scope === 'rules') {
        $lines[] = 'proxy-mode: ' . yamlScalarStr($router['proxy_mode'] ?? 'rule');
        $lines[] = 'sniffer: ' . yamlScalarStr(!empty($router['sniffer']));
        $lines[] = 'disable-quic: ' . yamlScalarStr(!empty($router['disable_quic']));
        $gt = (string) ($router['global_target'] ?? 'direct');
        $gtLabel = $gById[$gt]['name'] ?? $tById[$gt]['name'] ?? $gt;
        $lines[] = 'global-target: ' . yamlScalarStr($gtLabel);
    }

    if ($scope === 'full' || $scope === 'servers') {
        $lines[] = '';
        $lines[] = 'proxies:';
        if (!$tunnels) {
            $lines[] = '  []';
        }
        foreach ($tunnels as $t) {
            $type = $t['type'] ?? 'ssh';
            $lines[] = '  - id: ' . yamlScalarStr($t['id']);
            $lines[] = '    name: ' . yamlScalarStr($t['name']);
            $lines[] = '    type: ' . yamlScalarStr($type === 'xray' ? ($t['proto'] ?? 'xray') : 'ssh');
            $lines[] = '    listen-host: ' . yamlScalarStr($t['listen_host']);
            $lines[] = '    listen-port: ' . (int) $t['listen_port'];
            $lines[] = '    auto-reconnect: ' . yamlScalarStr(!empty($t['auto_reconnect']));
            if ($type === 'ssh') {
                $lines[] = '    server: ' . yamlScalarStr($t['ssh_host'] ?? '');
                $lines[] = '    port: ' . (int) ($t['ssh_port'] ?? 22);
                $lines[] = '    username: ' . yamlScalarStr($t['ssh_user'] ?? '');
                $lines[] = '    password: ' . yamlScalarStr($t['ssh_pass'] ?? '');
            } else {
                $lines[] = '    uri: ' . yamlScalarStr($t['uri'] ?? '');
            }
            if (($t['notes'] ?? '') !== '') {
                $lines[] = '    notes: ' . yamlScalarStr($t['notes']);
            }
        }
    }

    if ($scope === 'full' || $scope === 'rules') {
        $lines[] = '';
        $lines[] = 'proxy-groups:';
        $groups = $router['groups'] ?? [];
        if (!$groups) {
            $lines[] = '  []';
        }
        foreach ($groups as $g) {
            $lines[] = '  - id: ' . yamlScalarStr($g['id']);
            $lines[] = '    name: ' . yamlScalarStr($g['name']);
            $lines[] = '    type: ' . yamlScalarStr(($g['type'] ?? 'failover') === 'load_balance' ? 'load-balance' : 'failover');
            $lines[] = '    fallback: ' . yamlScalarStr($g['fallback'] ?? 'direct');
            $lines[] = '    members:';
            foreach ($g['members'] ?? [] as $mid) {
                $mName = $tById[$mid]['name'] ?? $mid;
                $lines[] = '      - ' . yamlScalarStr($mName);
            }
        }

        $providers = loadRuleProvidersAll();
        $lines[] = '';
        $lines[] = 'rules:';
        $rules = $router['rules'] ?? [];
        if (!$rules) {
            $lines[] = '  []';
        }
        foreach ($rules as $r) {
            $lines[] = '  - id: ' . yamlScalarStr($r['id']);
            $lines[] = '    name: ' . yamlScalarStr($r['name']);
            $lines[] = '    enabled: ' . yamlScalarStr(!empty($r['enabled']));
            $lines[] = '    match-type: ' . yamlScalarStr($r['match_type'] ?? 'domain');
            $rtgt = (string) ($r['target'] ?? 'direct');
            $rLabel = $gById[$rtgt]['name'] ?? $tById[$rtgt]['name'] ?? $rtgt;
            $lines[] = '    target: ' . yamlScalarStr($rLabel);
            $pid = (string) ($r['provider_id'] ?? '');
            if ($pid !== '' && isset($providers[$pid]) && count($r['patterns'] ?? []) === count($providers[$pid]['patterns'] ?? [])) {
                $lines[] = '    provider: ' . yamlScalarStr($pid) . ' # ' . count($r['patterns']) . ' patrones';
            } else {
                $lines[] = '    patterns:';
                foreach ($r['patterns'] ?? [] as $pat) {
                    $lines[] = '      - ' . yamlScalarStr($pat);
                }
            }
        }
    }

    return implode("\n", $lines) . "\n";
}

function importOpenClashYaml(string $yamlText, string $scope = 'full'): array
{
    $doc = parseSimpleYaml($yamlText);
    if (!is_array($doc)) {
        throw new InvalidArgumentException('El YAML está vacío o tiene un formato raíz inválido');
    }

    $providers = loadRuleProvidersAll();
    $applyServers = ($scope === 'servers') || ($scope === 'full' && array_key_exists('proxies', $doc));
    $applyRules   = ($scope === 'rules') || ($scope === 'full' && (
        array_key_exists('rules', $doc) ||
        array_key_exists('proxy-groups', $doc) ||
        array_key_exists('proxy-mode', $doc) ||
        array_key_exists('global-target', $doc)
    ));

    if (!$applyServers && !$applyRules) {
        throw new InvalidArgumentException('No se encontraron secciones proxies, proxy-groups ni rules en el YAML');
    }

    $serversCount = 0;
    $rulesCount   = 0;

    $updatedRouter = withDbLock(function () use ($doc, $providers, $applyServers, $applyRules, &$serversCount, &$rulesCount) {
        $existingTunnels = readDbRaw();
        $oldById = [];
        foreach ($existingTunnels as $et) {
            $oldById[$et['id']] = $et;
        }
        $router = readRouterConfigRaw();
        $now = date('c');

        $tunnels = $existingTunnels;
        if ($applyServers) {
            if (!isset($doc['proxies']) || !is_array($doc['proxies'])) {
                throw new InvalidArgumentException('Falta la lista proxies: en el YAML');
            }
            $newTunnels = [];
            $usedPorts  = [];
            foreach ($doc['proxies'] as $i => $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Entrada de servidor inválida en proxies[' . $i . ']');
                }
                $id = trim((string) ($item['id'] ?? ''));
                $rawType = strtolower(trim((string) ($item['type'] ?? 'ssh')));
                $type = $rawType === 'ssh' ? 'ssh' : 'xray';
                $name = trim((string) ($item['name'] ?? ''));
                $listenHost = trim((string) ($item['listen-host'] ?? $item['listen_host'] ?? '127.0.0.1'));
                $listenPort = (int) ($item['listen-port'] ?? $item['listen_port'] ?? (1080 + $i));
                $autoReconn = array_key_exists('auto-reconnect', $item)
                    ? !empty($item['auto-reconnect'])
                    : (array_key_exists('auto_reconnect', $item) ? !empty($item['auto_reconnect']) : true);
                $notes = trim((string) ($item['notes'] ?? ''));

                if ($listenHost === '' || !filter_var($listenHost, FILTER_VALIDATE_IP)) {
                    throw new InvalidArgumentException("IP de escucha inválida en proxy #" . ($i + 1));
                }
                if ($listenPort < 1024 || $listenPort > 65535) {
                    throw new InvalidArgumentException("Puerto local inválido ({$listenPort}) en proxy #" . ($i + 1));
                }
                if (($router['listen_host'] ?? '') === $listenHost && (
                    (int) ($router['socks_port'] ?? 0) === $listenPort ||
                    ((int) ($router['http_port'] ?? 0) > 0 && (int) $router['http_port'] === $listenPort)
                )) {
                    throw new InvalidArgumentException("El puerto {$listenHost}:{$listenPort} está reservado por OpenClash Gateway");
                }
                $portKey = "{$listenHost}:{$listenPort}";
                if (isset($usedPorts[$portKey])) {
                    throw new InvalidArgumentException("Puerto local duplicado en YAML: {$portKey}");
                }
                $usedPorts[$portKey] = true;

                if ($id === '' || !preg_match('/^[a-zA-Z0-9_-]+$/', $id)) {
                    $id = 'tun-' . bin2hex(random_bytes(4));
                }
                $prev = $oldById[$id] ?? null;

                $entry = [
                    'id'             => $id,
                    'type'           => $type,
                    'name'           => $name,
                    'listen_host'    => $listenHost,
                    'listen_port'    => $listenPort,
                    'auto_reconnect' => $autoReconn,
                    'desired_state'  => $prev['desired_state'] ?? 'stopped',
                    'notes'          => $notes,
                    'created_at'     => $prev['created_at'] ?? $now,
                    'updated_at'     => $now,
                ];

                if ($type === 'ssh') {
                    $sshHost = trim((string) ($item['server'] ?? $item['ssh_host'] ?? ''));
                    $sshPort = (int) ($item['port'] ?? $item['ssh_port'] ?? 22);
                    $sshUser = trim((string) ($item['username'] ?? $item['ssh_user'] ?? ''));
                    $sshPass = (string) ($item['password'] ?? $item['ssh_pass'] ?? '');
                    if ($sshHost === '' || $sshUser === '' || $sshPass === '') {
                        throw new InvalidArgumentException("Falta server/username/password en SSH proxy '" . ($name ?: $id) . "'");
                    }
                    if ($entry['name'] === '') {
                        $entry['name'] = $sshHost;
                    }
                    $entry['ssh_host'] = $sshHost;
                    $entry['ssh_port'] = $sshPort;
                    $entry['ssh_user'] = $sshUser;
                    $entry['ssh_pass'] = $sshPass;
                } else {
                    $uri = trim((string) ($item['uri'] ?? ''));
                    if ($uri === '' && isset($item['server'])) {
                        $protoMapped = $rawType === 'ss' ? 'shadowsocks' : ($rawType === 'socks5' ? 'socks' : $rawType);
                        $hasTls = array_key_exists('tls', $item) ? !empty($item['tls']) : ($protoMapped === 'trojan');
                        $clashFlat = [
                            'protocol'      => $protoMapped,
                            'address'       => (string) $item['server'],
                            'port'          => (int) ($item['port'] ?? 443),
                            'id'            => (string) ($item['uuid'] ?? $item['password'] ?? $item['id'] ?? ''),
                            'username'      => (string) ($item['username'] ?? $item['user'] ?? ''),
                            'password'      => (string) ($item['password'] ?? $item['pass'] ?? ''),
                            'network'       => strtolower((string) ($item['network'] ?? 'tcp')),
                            'security'      => !empty($item['reality-opts']) ? 'reality' : ($hasTls ? 'tls' : 'none'),
                            'sni'           => (string) ($item['servername'] ?? $item['sni'] ?? ''),
                            'fp'            => (string) ($item['client-fingerprint'] ?? ''),
                            'allowInsecure' => !empty($item['skip-cert-verify']),
                        ];
                        if (!empty($item['cipher'])) $clashFlat['cipher'] = (string) $item['cipher'];
                        if (!empty($item['method'])) $clashFlat['method'] = (string) $item['method'];
                        if (!empty($item['encryption'])) $clashFlat['encryption'] = (string) $item['encryption'];
                        elseif ($protoMapped === 'vmess' && !empty($item['cipher'])) $clashFlat['encryption'] = (string) $item['cipher'];
                        if (!empty($item['alpn'])) $clashFlat['alpn'] = $item['alpn'];
                        if (!empty($item['flow'])) $clashFlat['flow'] = (string) $item['flow'];
                        if (!empty($item['ws-opts']) && is_array($item['ws-opts'])) {
                            if (!empty($item['ws-opts']['path'])) $clashFlat['path'] = (string) $item['ws-opts']['path'];
                            if (!empty($item['ws-opts']['headers']['Host'])) $clashFlat['host'] = (string) $item['ws-opts']['headers']['Host'];
                        }
                        if (!empty($item['httpupgrade-opts']) && is_array($item['httpupgrade-opts'])) {
                            if (!empty($item['httpupgrade-opts']['path'])) $clashFlat['path'] = (string) $item['httpupgrade-opts']['path'];
                            $huH = $item['httpupgrade-opts']['host'] ?? $item['httpupgrade-opts']['headers']['Host'] ?? '';
                            if ($huH !== '') $clashFlat['host'] = (string) $huH;
                        }
                        if (!empty($item['xhttp-opts']) && is_array($item['xhttp-opts'])) {
                            if (!empty($item['xhttp-opts']['path'])) $clashFlat['path'] = (string) $item['xhttp-opts']['path'];
                            $xhH = $item['xhttp-opts']['host'] ?? $item['xhttp-opts']['headers']['Host'] ?? '';
                            if ($xhH !== '') $clashFlat['host'] = (string) $xhH;
                        }
                        if (!empty($item['grpc-opts']['grpc-service-name'])) {
                            $clashFlat['serviceName'] = (string) $item['grpc-opts']['grpc-service-name'];
                        }
                        if (!empty($item['reality-opts']) && is_array($item['reality-opts'])) {
                            $clashFlat['pbk'] = (string) ($item['reality-opts']['public-key'] ?? '');
                            $clashFlat['sid'] = (string) ($item['reality-opts']['short-id'] ?? '');
                            if (!empty($item['reality-opts']['spider-x'])) {
                                $clashFlat['spx'] = (string) $item['reality-opts']['spider-x'];
                            }
                        }
                        $uri = json_encode($clashFlat, JSON_UNESCAPED_SLASHES);
                    }
                    $p = parseXrayUri($uri);
                    if ($entry['name'] === '') {
                        $entry['name'] = $p['name'] !== '' ? $p['name'] : $p['host'];
                    }
                    $entry['uri']          = $uri;
                    $entry['proto']        = $p['proto'];
                    $entry['remote_label'] = $p['label'];
                }
                $newTunnels[] = $entry;
            }
            $tunnels = $newTunnels;
            writeDbRaw($tunnels);
        }
        $serversCount = count($tunnels);

        $tunnelIdByName = [];
        $tunnelValidIds = [];
        foreach ($tunnels as $t) {
            $tunnelValidIds[$t['id']] = true;
            $tunnelIdByName[strtolower(trim($t['name']))] = $t['id'];
        }

        $resolveServerId = function (string $ref) use ($tunnelValidIds, $tunnelIdByName): string {
            $ref = trim($ref);
            if (isset($tunnelValidIds[$ref])) {
                return $ref;
            }
            $lk = strtolower($ref);
            if (isset($tunnelIdByName[$lk])) {
                return $tunnelIdByName[$lk];
            }
            throw new InvalidArgumentException("Servidor no encontrado en YAML: '{$ref}'");
        };

        if ($applyRules) {
            if (array_key_exists('proxy-mode', $doc)) {
                $pm = strtolower(trim((string) $doc['proxy-mode']));
                if (!in_array($pm, ['rule', 'global', 'direct'], true)) {
                    throw new InvalidArgumentException("proxy-mode inválido: {$pm}");
                }
                $router['proxy_mode'] = $pm;
            }
            if (array_key_exists('sniffer', $doc)) {
                $router['sniffer'] = !empty($doc['sniffer']);
            }
            if (array_key_exists('disable-quic', $doc)) {
                $router['disable_quic'] = !empty($doc['disable-quic']);
            }

            if (array_key_exists('proxy-groups', $doc)) {
                if (!is_array($doc['proxy-groups'])) {
                    throw new InvalidArgumentException('proxy-groups debe ser una lista YAML');
                }
                $groups = [];
                foreach ($doc['proxy-groups'] as $gi => $gItem) {
                    if (!is_array($gItem)) {
                        throw new InvalidArgumentException('Grupo inválido en proxy-groups[' . $gi . ']');
                    }
                    $gid = trim((string) ($gItem['id'] ?? ''));
                    if ($gid === '' || !preg_match('/^[a-zA-Z0-9_-]+$/', $gid)) {
                        $gid = 'grp-' . bin2hex(random_bytes(4));
                    }
                    $gName = trim((string) ($gItem['name'] ?? $gid));
                    $rawGType = strtolower(trim((string) ($gItem['type'] ?? 'failover')));
                    $gType = in_array($rawGType, ['load-balance', 'load_balance'], true) ? 'load_balance' : 'failover';
                    $fb = strtolower(trim((string) ($gItem['fallback'] ?? 'direct')));
                    if (!in_array($fb, ['direct', 'block'], true)) {
                        $fb = 'direct';
                    }
                    $rawMembers = $gItem['members'] ?? $gItem['proxies'] ?? [];
                    if (!is_array($rawMembers)) {
                        $rawMembers = [];
                    }
                    $members = [];
                    foreach ($rawMembers as $mRef) {
                        $mid = $resolveServerId((string) $mRef);
                        if (!in_array($mid, $members, true)) {
                            $members[] = $mid;
                        }
                    }
                    if (!$members) {
                        throw new InvalidArgumentException("El grupo '{$gName}' debe tener al menos un miembro en members:");
                    }
                    $groups[] = [
                        'id'       => $gid,
                        'name'     => $gName,
                        'type'     => $gType,
                        'members'  => $members,
                        'fallback' => $fb,
                    ];
                }
                $router['groups'] = $groups;
            }

            $groupIdByName = [];
            $groupValidIds = [];
            foreach ($router['groups'] ?? [] as $g) {
                $groupValidIds[$g['id']] = true;
                $groupIdByName[strtolower(trim($g['name']))] = $g['id'];
            }

            $resolveAnyTarget = function (string $ref) use ($tunnelValidIds, $tunnelIdByName, $groupValidIds, $groupIdByName): string {
                $ref = trim($ref);
                $lk = strtolower($ref);
                if ($lk === '' || $lk === 'direct' || $lk === 'directo') {
                    return 'direct';
                }
                if ($lk === 'block' || $lk === 'reject' || $lk === 'bloquear') {
                    return 'block';
                }
                if (isset($groupValidIds[$ref]) || isset($tunnelValidIds[$ref])) {
                    return $ref;
                }
                if (isset($groupIdByName[$lk])) {
                    return $groupIdByName[$lk];
                }
                if (isset($tunnelIdByName[$lk])) {
                    return $tunnelIdByName[$lk];
                }
                throw new InvalidArgumentException("Destino no encontrado en YAML: '{$ref}'");
            };

            if (array_key_exists('global-target', $doc)) {
                $router['global_target'] = $resolveAnyTarget((string) $doc['global-target']);
            } elseif (!isset($groupValidIds[$router['global_target'] ?? '']) && !isset($tunnelValidIds[$router['global_target'] ?? '']) && !in_array($router['global_target'] ?? '', ['direct', 'block'], true)) {
                $router['global_target'] = 'direct';
            }

            if (array_key_exists('rules', $doc)) {
                if (!is_array($doc['rules'])) {
                    throw new InvalidArgumentException('rules: debe ser una lista YAML');
                }
                $rules = [];
                foreach ($doc['rules'] as $ri => $rItem) {
                    if (is_string($rItem)) {
                        $parts = array_map('trim', explode(',', $rItem));
                        if (count($parts) >= 3) {
                            $clashEntry = parseClashPatternEntry($parts[0] . ',' . $parts[1]);
                            if ($clashEntry !== null) {
                                $tRef = $resolveAnyTarget($parts[2]);
                                $rules[] = [
                                    'id'         => 'rule-' . bin2hex(random_bytes(4)),
                                    'name'       => $parts[1],
                                    'match_type' => 'clash',
                                    'patterns'   => [$clashEntry],
                                    'target'     => $tRef,
                                    'enabled'    => true,
                                ];
                            }
                        }
                        continue;
                    }
                    if (!is_array($rItem)) {
                        throw new InvalidArgumentException('Regla inválida en rules[' . $ri . ']');
                    }
                    $rid = trim((string) ($rItem['id'] ?? ''));
                    if ($rid === '' || !preg_match('/^[a-zA-Z0-9_-]+$/', $rid)) {
                        $rid = 'rule-' . bin2hex(random_bytes(4));
                    }
                    $rName = trim((string) ($rItem['name'] ?? ''));
                    $rEn   = array_key_exists('enabled', $rItem) ? !empty($rItem['enabled']) : true;
                    $rMt   = strtolower(trim((string) ($rItem['match-type'] ?? $rItem['match_type'] ?? 'domain')));
                    $rTgt  = $resolveAnyTarget((string) ($rItem['target'] ?? 'direct'));
                    $pid   = trim((string) ($rItem['provider'] ?? ''));

                    if ($pid !== '' && isset($providers[$pid])) {
                        $rMt = 'clash';
                        $patterns = array_values($providers[$pid]['patterns'] ?? []);
                        if ($rName === '') {
                            $rName = trim(($providers[$pid]['emoji'] ?? '') . ' ' . ($providers[$pid]['short_name'] ?? $pid));
                        }
                    } else {
                        if (!in_array($rMt, ['domain', 'full', 'keyword', 'ip', 'clash'], true)) {
                            throw new InvalidArgumentException("match-type inválido '{$rMt}' en regla '" . ($rName ?: $rid) . "'");
                        }
                        $rawPats = $rItem['patterns'] ?? [];
                        $rawStr = is_array($rawPats) ? implode("\n", array_map('strval', $rawPats)) : (string) $rawPats;
                        $patterns = parseRulePatterns($rawStr, $rMt);
                        $pid = '';
                        if ($rName === '') {
                            $rName = $patterns[0];
                        }
                    }

                    $entryRule = [
                        'id'         => $rid,
                        'name'       => $rName,
                        'match_type' => $rMt,
                        'patterns'   => $patterns,
                        'target'     => $rTgt,
                        'enabled'    => $rEn,
                    ];
                    if ($pid !== '') {
                        $entryRule['provider_id'] = $pid;
                    }
                    $rules[] = $entryRule;
                }
                $router['rules'] = sortRouterRules($rules);
            }

            $router['updated_at'] = $now;
            writeRouterConfigRaw($router);
        }
        $rulesCount = count($router['rules'] ?? []);
        return $router;
    });

    $reloaded = reloadRouterIfRunning();
    return [
        'router'        => $updatedRouter,
        'reloaded'      => $reloaded,
        'servers_saved' => $serversCount,
        'rules_saved'   => $rulesCount,
    ];
}

function websiteCheckRouter(): array
{
    $router = loadRouterConfig();
    $rt = getRouterRuntime($router);
    $useProxy = !empty($rt['socks_open']);
    $targets = [
        'google'     => 'http://www.gstatic.com/generate_204',
        'youtube'    => 'https://www.youtube.com/generate_204',
        'github'     => 'https://github.com/robots.txt',
        'cloudflare' => 'https://cp.cloudflare.com/',
    ];
    $results = [];
    foreach ($targets as $k => $url) {
        if ($useProxy) {
            $res = testTunnelCurl([
                'listen_host' => $router['listen_host'],
                'listen_port' => $router['socks_port'],
            ], $url);
            $results[$k] = ['ok' => !empty($res['ok']), 'latency_ms' => $res['latency_ms'] ?? null, 'code' => $res['http_code'] ?? 0, 'via' => 'gateway'];
        } else {
            $ch = curl_init($url);
            $t0 = microtime(true);
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_TIMEOUT => 5]);
            curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_errno($ch);
            curl_close($ch);
            $ms = (int) round((microtime(true) - $t0) * 1000);
            $results[$k] = ['ok' => ($err === 0 && $code >= 200 && $code < 400), 'latency_ms' => $ms, 'code' => $code, 'via' => 'direct'];
        }
    }
    return ['results' => $results, 'via_gateway' => $useProxy];
}

function getGeoStatus(): array
{
    $out = [];
    foreach (['geoip' => __DIR__ . '/bin/geoip.dat', 'geosite' => __DIR__ . '/bin/geosite.dat'] as $k => $path) {
        $ex = file_exists($path);
        $out[$k] = [
            'exists'     => $ex,
            'size_kb'    => $ex ? (int) round(filesize($path) / 1024) : 0,
            'updated_at' => $ex ? date('c', (int) filemtime($path)) : '',
        ];
    }
    return $out;
}

function updateGeoAssets(): array
{
    $urls = [
        __DIR__ . '/bin/geoip.dat'   => 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat',
        __DIR__ . '/bin/geosite.dat' => 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
    ];
    foreach ($urls as $dest => $url) {
        $ch = curl_init($url);
        $tmp = $dest . '.tmp';
        $fp = fopen($tmp, 'wb');
        curl_setopt_array($ch, [
            CURLOPT_FILE           => $fp,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT        => 45,
            CURLOPT_USERAGENT      => 'OpenClash-PC/1.4',
        ]);
        $ok = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        fclose($fp);
        if (!$ok || $code < 200 || $code >= 300 || filesize($tmp) < 10000) {
            @unlink($tmp);
            throw new RuntimeException("Error descargando " . basename($dest) . ": HTTP {$code} {$err}");
        }
        rename($tmp, $dest);
    }
    return getGeoStatus();
}

function saveSubscription(array $input): array
{
    $id = trim((string) ($input['id'] ?? ''));
    $name = trim((string) ($input['name'] ?? '')) ?: 'Suscripción Clash';
    $url = trim((string) ($input['url'] ?? ''));
    if (!preg_match('#^https?://#i', $url)) {
        throw new InvalidArgumentException('La URL debe empezar con http:// o https://');
    }
    return withDbLock(function () use ($id, $name, $url) {
        $cfg = readRouterConfigRaw();
        $subs = $cfg['subscriptions'] ?? [];
        $newSub = ['id' => $id ?: ('sub-' . bin2hex(random_bytes(4))), 'name' => $name, 'url' => $url, 'updated_at' => ''];
        $found = false;
        foreach ($subs as &$s) {
            if ($id !== '' && ($s['id'] ?? '') === $id) {
                $s = $newSub;
                $found = true;
                break;
            }
        }
        unset($s);
        if (!$found) $subs[] = $newSub;
        $cfg['subscriptions'] = $subs;
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function deleteSubscription(string $subId): array
{
    return withDbLock(function () use ($subId) {
        $cfg = readRouterConfigRaw();
        $cfg['subscriptions'] = array_values(array_filter($cfg['subscriptions'] ?? [], fn($s) => ($s['id'] ?? '') !== $subId));
        writeRouterConfigRaw($cfg);
        return $cfg;
    });
}

function updateSubscriptionNow(string $subId): array
{
    $cfg = loadRouterConfig();
    $target = null;
    foreach ($cfg['subscriptions'] ?? [] as $s) {
        if (($s['id'] ?? '') === $subId) {
            $target = $s;
            break;
        }
    }
    if (!$target) throw new RuntimeException('Suscripción no encontrada');
    $ch = curl_init($target['url']);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 25,
        CURLOPT_USERAGENT      => 'OpenClash/0.47.110 ClashMeta/1.18',
    ]);
    $yaml = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    if (!is_string($yaml) || $code < 200 || $code >= 300) {
        throw new RuntimeException("Error descargando suscripción (HTTP {$code}): {$err}");
    }
    $profName = preg_replace('/[^a-z0-9._-]/', '', strtolower((string) $target['name'])) ?: $subId;
    saveRouterProfile($profName);
    $res = importOpenClashYaml($yaml, 'full');
    withDbLock(function () use ($subId, $profName) {
        $fresh = readRouterConfigRaw();
        foreach ($fresh['subscriptions'] as &$s) {
            if (($s['id'] ?? '') === $subId) {
                $s['updated_at'] = date('c');
            }
        }
        unset($s);
        writeRouterConfigRaw($fresh);
    });
    saveRouterProfile($profName);
    $res['profile'] = $profName;
    return $res;
}

function buildDebugSnapshot(): string
{
    $router = loadRouterConfig();
    $rt = getRouterRuntime($router);
    $tunnels = loadTunnels();
    $out = [
        '=== OpenClash PC Debug Report ===',
        'Generated: ' . date('c'),
        'OC Mod Version: ' . SOCKS_OC_MOD_VERSION,
        'Core Version: ' . ($rt['xray_version'] ?? 'Xray'),
        'Router Status: ' . ($rt['status'] ?? 'stopped') . ' | SOCKS: ' . $router['listen_host'] . ':' . $router['socks_port'],
        'Tunnels Configured: ' . count($tunnels),
        '',
        '--- Active Router Config JSON ---',
        json_encode($router, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        '',
        '--- Generated Xray Config JSON ---',
        json_encode(buildRouterXrayConfig($router), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        '',
        '--- Router Recent Logs (tail 80) ---',
        implode("\n", array_slice(readTunnelLogs(SOCKS_ROUTER_ID), -80)),
    ];
    return implode("\n", $out) . "\n";
}

function exportFullBackupBundle(): array
{
    return [
        'version'     => SOCKS_OC_MOD_VERSION,
        'exported_at' => date('c'),
        'tunnels'     => loadTunnels(),
        'router'      => loadRouterConfig(),
        'profiles'    => readProfilesMap(),
    ];
}

function restoreFullBackupBundle(array $bundle): array
{
    if (!isset($bundle['router']) || !is_array($bundle['router']) || !isset($bundle['tunnels']) || !is_array($bundle['tunnels'])) {
        throw new InvalidArgumentException('Archivo de respaldo JSON inválido');
    }
    withDbLock(function () use ($bundle) {
        writeDbRaw(array_values($bundle['tunnels']));
        $def = defaultRouterConfig();
        $router = array_merge($def, $bundle['router']);
        writeRouterConfigRaw($router);
        if (isset($bundle['profiles']) && is_array($bundle['profiles'])) {
            writeGuardedJson(SOCKS_PROFILES_FILE, $bundle['profiles']);
        }
    });
    $reloaded = reloadRouterIfRunning();
    return ['router' => loadRouterConfig(), 'reloaded' => $reloaded];
}
