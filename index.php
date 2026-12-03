<?php

require __DIR__ . '/lib.php';

startAuthSession();

// --- API JSON ---
if (isset($_GET['api'])) {
    header('Content-Type: application/json; charset=utf-8');
    $api = $_GET['api'];

    try {
        if ($api === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $password = (string) ($input['password'] ?? '');
            if (!verifyPanelPassword($password)) {
                http_response_code(401);
                echo json_encode(['ok' => false, 'error' => 'Contraseña incorrecta']);
                exit;
            }
            session_regenerate_id(true);
            $_SESSION['socks_auth'] = true;
            echo json_encode(['ok' => true]);
            exit;
        }

        if ($api === 'logout' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $_SESSION = [];
            if (ini_get('session.use_cookies')) {
                $params = session_get_cookie_params();
                setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
            }
            session_destroy();
            echo json_encode(['ok' => true]);
            exit;
        }

        if (!isAuthenticated()) {
            http_response_code(401);
            echo json_encode(['ok' => false, 'error' => 'No autenticado', 'auth_required' => true]);
            exit;
        }

        if ($api === 'change_password' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $current = (string) ($input['current_password'] ?? '');
            $newPass = (string) ($input['new_password'] ?? '');
            $confirm = (string) ($input['confirm_password'] ?? '');
            if ($newPass !== $confirm) {
                throw new InvalidArgumentException('Las contraseñas nuevas no coinciden');
            }
            changePanelPassword($current, $newPass);
            echo json_encode(['ok' => true]);
            exit;
        }

        if ($api === 'list') {
            $tunnels = loadTunnels();
            $out = [];
            foreach ($tunnels as $t) {
                $rt = getTunnelRuntime($t);
                $t['type'] = $t['type'] ?? 'ssh';
                $t['runtime'] = $rt;
                $out[] = $t;
            }
            $router = loadRouterConfig();
            $router['runtime'] = getRouterRuntime($router);
            if ($router['runtime']['status'] === 'running') ensureClashBridgeRunning($router);
            $router['desktop_sync'] = getDesktopSyncRuntime();
            $router['profiles'] = listRouterProfiles();
            echo json_encode([
                'ok'             => true,
                'tunnels'        => $out,
                'router'         => $router,
                'ping_cache'     => loadPingCache(),
                'rule_providers' => loadRuleProvidersMeta(),
                'geo_status'     => getGeoStatus(),
            ]);
            exit;
        }

        if ($api === 'save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $id = !empty($input['id']) ? (string) $input['id'] : null;
            $prev = $id ? findTunnel($id) : null;
            $wasRunning = false;
            if ($prev) {
                $rt = getTunnelRuntime($prev);
                $wasRunning = ($rt['status'] !== 'stopped');
            }
            $saved = sanitizeTunnelInput($input, $id);
            $needsRestart = false;
            if ($wasRunning && $prev) {
                $prevType = $prev['type'] ?? 'ssh';
                $newType  = $saved['type'] ?? 'ssh';
                $needsRestart = (
                    $prevType !== $newType ||
                    $prev['listen_host'] !== $saved['listen_host'] ||
                    (int) $prev['listen_port'] !== (int) $saved['listen_port']
                );
                if (!$needsRestart && $newType === 'ssh') {
                    $needsRestart = (
                        ($prev['ssh_host'] ?? '') !== ($saved['ssh_host'] ?? '') ||
                        (int) ($prev['ssh_port'] ?? 22) !== (int) ($saved['ssh_port'] ?? 22) ||
                        ($prev['ssh_user'] ?? '') !== ($saved['ssh_user'] ?? '') ||
                        ($prev['ssh_pass'] ?? '') !== ($saved['ssh_pass'] ?? '')
                    );
                } elseif (!$needsRestart && $newType === 'xray') {
                    $needsRestart = (($prev['uri'] ?? '') !== ($saved['uri'] ?? ''));
                }
                if ($needsRestart) {
                    startTunnel($saved['id']);
                }
                if (
                    $prev['listen_host'] !== $saved['listen_host'] ||
                    (int) $prev['listen_port'] !== (int) $saved['listen_port']
                ) {
                    reloadRouterIfRunning();
                }
            }
            echo json_encode(['ok' => true, 'tunnel' => $saved, 'restarted' => $needsRestart]);
            exit;
        }

        if ($api === 'action' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $id = (string) ($input['id'] ?? '');
            $act = (string) ($input['action'] ?? '');
            if ($id === '') {
                throw new InvalidArgumentException('ID requerido');
            }
            if ($act === 'start') {
                startTunnel($id);
            } elseif ($act === 'stop') {
                stopTunnel($id);
            } elseif ($act === 'restart') {
                stopTunnel($id);
                startTunnel($id);
            } elseif ($act === 'delete') {
                deleteTunnel($id);
            } else {
                throw new InvalidArgumentException('Acción no válida');
            }
            echo json_encode(['ok' => true]);
            exit;
        }

        if ($api === 'test' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $id  = (string) ($input['id'] ?? '');
            $url = trim((string) ($input['url'] ?? 'https://api.ipify.org?format=json'));
            $t = findTunnel($id);
            if (!$t) {
                throw new RuntimeException('Túnel no encontrado');
            }
            $rt = getTunnelRuntime($t);
            if (!$rt['port_open']) {
                throw new RuntimeException("El puerto SOCKS5 {$t['listen_host']}:{$t['listen_port']} no está escuchando. Inicia el túnel primero.");
            }
            $res = testTunnelCurl($t, $url);
            echo json_encode(['ok' => true, 'result' => $res]);
            exit;
        }

        if ($api === 'logs') {
            $id = (string) ($_GET['id'] ?? '');
            if ($id === '' || ($id !== SOCKS_ROUTER_ID && !findTunnel($id))) {
                throw new RuntimeException('Túnel no encontrado');
            }
            echo json_encode(['ok' => true, 'lines' => readTunnelLogs($id)]);
            exit;
        }

        if ($api === 'router_action' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $act = (string) ($input['action'] ?? '');
            if ($act === 'start') {
                startRouter();
            } elseif ($act === 'stop') {
                stopRouter();
            } elseif ($act === 'restart') {
                stopRouter();
                startRouter();
            } else {
                throw new InvalidArgumentException('Acción no válida');
            }
            echo json_encode(['ok' => true]);
            exit;
        }

        if ($api === 'router_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $prev = loadRouterConfig();
            $cfg = saveRouterSettings($input);
            $watchKeys = ['listen_host','socks_port','http_port','api_port','cn_port','global_target','proxy_mode','sniffer','disable_quic','udp_proxy','bypass_lan','common_ports_only','common_ports','dns_server','custom_dns_bypass','overwrite_rules','log_level','proxy_auth_user','proxy_auth_pass','wan_ac_black_ips','wan_ac_black_ports','custom_hosts','urltest_interval','urltest_url'];
            $xrayChanged = false;
            foreach ($watchKeys as $wk) {
                if (($prev[$wk] ?? null) !== ($cfg[$wk] ?? null)) {
                    $xrayChanged = true;
                    break;
                }
            }
            $reloaded = $xrayChanged ? reloadRouterIfRunning() : false;
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_rule_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $cfg = saveRouterRule($input);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_rule_toggle' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $ruleId = (string) ($input['id'] ?? '');
            $enabled = !empty($input['enabled']);
            $cfg = toggleRouterRule($ruleId, $enabled);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_rule_move' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $ruleId = (string) ($input['id'] ?? '');
            $dir = (string) ($input['dir'] ?? 'up');
            $cfg = moveRouterRule($ruleId, $dir);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_rule_delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $ruleId = (string) ($input['id'] ?? '');
            $cfg = deleteRouterRule($ruleId);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_test' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $url = trim((string) ($input['url'] ?? 'https://api.ipify.org?format=json'));
            $res = testRouterCurl($url);
            echo json_encode(['ok' => true, 'result' => $res]);
            exit;
        }

        if ($api === 'router_group_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $cfg = saveRouterGroup($input);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_group_delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $id = (string) ($input['id'] ?? $_GET['id'] ?? '');
            if ($id === '') {
                throw new InvalidArgumentException('Falta id del grupo');
            }
            $cfg = deleteRouterGroup($id);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_network') {
            $limit = max(20, min(150, (int) ($_GET['limit'] ?? 150)));
            echo json_encode(array_merge(['ok' => true], getRouterNetworkEvents($limit)));
            exit;
        }

        if ($api === 'router_network_clear' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            clearRouterNetworkLogs();
            echo json_encode(['ok' => true]);
            exit;
        }

        if ($api === 'router_rule_target' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $ruleId = (string) ($input['id'] ?? '');
            $target = (string) ($input['target'] ?? 'direct');
            $cfg = setRouterRuleTarget($ruleId, $target);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_ping' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $pings = pingAllTunnelsLatency();
            echo json_encode(['ok' => true, 'ping_cache' => $pings]);
            exit;
        }

        if ($api === 'router_myip') {
            echo json_encode(array_merge(['ok' => true], getGatewayPublicIpInfo()));
            exit;
        }

        if ($api === 'router_pac') {
            $pac = buildGatewayPacScript(loadRouterConfig());
            if (!empty($_GET['download'])) {
                header('Content-Type: application/x-ns-proxy-autoconfig');
                header('Content-Disposition: attachment; filename="openclash-pc.pac"');
                echo $pac;
                exit;
            }
            echo json_encode(['ok' => true, 'pac' => $pac]);
            exit;
        }

        if ($api === 'router_close_connections' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $reloaded = closeRouterConnections();
            echo json_encode(['ok' => true, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_rule_import_provider' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $pid = (string) ($input['provider_id'] ?? '');
            $target = (string) ($input['target'] ?? '');
            $cfg = importRuleProviderRule($pid, $target);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_profile_apply_reyre' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $tpl = (string) ($input['template'] ?? 'reyre-k');
            $cfg = applyReyreProfile($tpl);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_profile_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $name = (string) ($input['name'] ?? '');
            $cfg = saveRouterProfile($name);
            echo json_encode(['ok' => true, 'router' => $cfg]);
            exit;
        }

        if ($api === 'router_profile_switch' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $name = (string) ($input['name'] ?? '');
            $cfg = switchRouterProfile($name);
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'router' => $cfg, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_profile_delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $name = (string) ($input['name'] ?? '');
            $cfg = deleteRouterProfile($name);
            echo json_encode(['ok' => true, 'router' => $cfg]);
            exit;
        }

        if ($api === 'router_config_raw') {
            $router = loadRouterConfig();
            echo json_encode([
                'ok'          => true,
                'xray_config' => buildRouterXrayConfig($router),
                'router_cfg'  => $router,
            ]);
            exit;
        }

        if ($api === 'router_website_check') {
            echo json_encode(['ok' => true, 'data' => websiteCheckRouter()]);
            exit;
        }

        if ($api === 'router_flush_dns' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $reloaded = reloadRouterIfRunning();
            appendTunnelLog(SOCKS_ROUTER_ID, 'Caché DNS y sesión de resolución reiniciada.');
            echo json_encode(['ok' => true, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_geo_update' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $geo = updateGeoAssets();
            $reloaded = reloadRouterIfRunning();
            echo json_encode(['ok' => true, 'geo_status' => $geo, 'reloaded' => $reloaded]);
            exit;
        }

        if ($api === 'router_sub_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $cfg = saveSubscription($input);
            echo json_encode(['ok' => true, 'router' => $cfg]);
            exit;
        }

        if ($api === 'router_sub_delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $cfg = deleteSubscription((string) ($input['id'] ?? ''));
            echo json_encode(['ok' => true, 'router' => $cfg]);
            exit;
        }

        if ($api === 'router_sub_update' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $res = updateSubscriptionNow((string) ($input['id'] ?? ''));
            echo json_encode(array_merge(['ok' => true], $res));
            exit;
        }

        if ($api === 'router_debug_snapshot') {
            $snap = buildDebugSnapshot();
            if (!empty($_GET['download'])) {
                header('Content-Type: text/plain; charset=utf-8');
                header('Content-Disposition: attachment; filename="openclash-debug-' . date('Ymd-His') . '.log"');
                echo $snap;
                exit;
            }
            echo json_encode(['ok' => true, 'snapshot' => $snap]);
            exit;
        }

        if ($api === 'router_backup_export') {
            $bundle = exportFullBackupBundle();
            if (!empty($_GET['download'])) {
                header('Content-Type: application/json; charset=utf-8');
                header('Content-Disposition: attachment; filename="openclash-backup-' . date('Ymd-His') . '.json"');
                echo json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                exit;
            }
            echo json_encode(['ok' => true, 'backup' => $bundle]);
            exit;
        }

        if ($api === 'router_backup_restore' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $res = restoreFullBackupBundle($input);
            echo json_encode(array_merge(['ok' => true], $res));
            exit;
        }

        if ($api === 'router_yaml_export') {
            $scope = strtolower(trim((string) ($_GET['scope'] ?? 'full')));
            if (!in_array($scope, ['full', 'servers', 'rules'], true)) {
                $scope = 'full';
            }
            $yaml = exportOpenClashYaml($scope);
            if (!empty($_GET['download'])) {
                header('Content-Type: text/yaml; charset=utf-8');
                header('Content-Disposition: attachment; filename="openclash-' . $scope . '.yaml"');
                echo $yaml;
                exit;
            }
            echo json_encode(['ok' => true, 'scope' => $scope, 'yaml' => $yaml]);
            exit;
        }

        if ($api === 'router_yaml_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
            $yaml  = (string) ($input['yaml'] ?? '');
            $scope = strtolower(trim((string) ($input['scope'] ?? 'full')));
            if (!in_array($scope, ['full', 'servers', 'rules'], true)) {
                $scope = 'full';
            }
            $res = importOpenClashYaml($yaml, $scope);
            echo json_encode(array_merge(['ok' => true], $res));
            exit;
        }

        if ($api === 'export') {
            $id = (string) ($_GET['id'] ?? '');
            $t = findTunnel($id);
            if (!$t) {
                throw new RuntimeException('Túnel no encontrado');
            }
            echo json_encode([
                'ok'      => true,
                'php'     => buildPhpSnippet($t),
                'systemd' => buildSystemdUnit($t),
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Endpoint no válido']);
    } catch (Throwable $e) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => $e->getMessage()]);
    }
    exit;
}
?><!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SSH SOCKS5 Manager · OpenClash Mod</title>
<link rel="stylesheet" href="assets/openclash/css/oc.css?v=0.47.110">
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-solid: #ffffff;
    --surface-hover: #f1f5f9;
    --input-bg: #ffffff;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #374151;
    --muted: #64748b;
    --subtle: #475569;
    --accent: #002b49;
    --accent-hover: #003d66;
    --green: #059669;
    --amber: #d97706;
    --red: #dc2626;
    --radius: 8px;
  }
  body.oc-dark {
    --bg: #0b1120;
    --surface: rgba(17, 24, 39, 0.92);
    --surface-solid: #111827;
    --surface-hover: #1e293b;
    --input-bg: #090d16;
    --border: #273549;
    --border-strong: #3b4d68;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --subtle: #cbd5e1;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Segoe UI", Roboto, "Helvetica Neue", Arial, "Noto Sans", sans-serif;
    background-color: var(--bg);
    color: var(--text);
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }
  body.oc-dark {
    background-image: radial-gradient(circle at top right, #172554 0%, var(--bg) 50%);
    background-attachment: fixed;
  }
  .container { max-width: 1320px; margin: 0 auto; padding: 18px 20px 56px; }
  .header {
    display: flex; flex-wrap: wrap; gap: 14px;
    align-items: center; justify-content: space-between;
    background: #002b49;
    color: #fff;
    padding: 12px 18px;
    border-radius: var(--radius);
    margin-bottom: 14px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, .08);
  }
  body.oc-dark .header {
    background: #0f172a;
    border: 1px solid var(--border);
  }
  .title-wrap { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .title-wrap h1 { margin: 0; font-size: 1.08rem; font-weight: 700; letter-spacing: -0.01em; color: #fff; }
  .header .summary-pill { color: #cbd5e1; }
  .header .summary-pill b { color: #fff; }
  .summary-pill {
    font-size: 12px; color: var(--muted);
    display: inline-flex; align-items: center; gap: 8px;
  }
  .summary-pill b { color: var(--accent); font-weight: 600; }

  .btn {
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    height: 32px;
    padding: 0 12px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    transition: background .14s ease, color .14s ease, border-color .14s ease;
  }
  .btn:hover { background: var(--surface-hover); color: var(--accent); border-color: var(--accent); }
  .btn:disabled { opacity: .38; cursor: not-allowed; }
  .btn-primary { background: var(--accent); color: #fff; border-color: var(--accent); font-weight: 600; }
  .btn-primary:hover { background: var(--accent-hover); color: #fff; border-color: var(--accent-hover); }
  body.oc-dark .btn-primary { color: #082f49; }
  body.oc-dark .btn-primary:hover { color: #082f49; }
  .header .btn { background: rgba(255,255,255,.1); border-color: rgba(255,255,255,.22); color: #fff; }
  .header .btn:hover { background: rgba(255,255,255,.2); border-color: rgba(255,255,255,.4); color: #fff; }
  .header .btn-primary { background: #fff; color: #002b49; border-color: #fff; }
  .header .btn-primary:hover { background: #e2e8f0; color: #002b49; border-color: #e2e8f0; }
  .btn-sm { height: 28px; padding: 0 11px; font-size: 12px; }
  .btn-icon {
    width: 28px; height: 28px; padding: 0;
    border-color: var(--border); background: var(--surface); color: var(--muted);
  }
  .btn-icon:hover { background: var(--surface-hover); color: var(--accent); border-color: var(--accent); }
  .btn-icon.danger:hover { color: var(--red); border-color: rgba(220,38,38,.4); background: rgba(220,38,38,.08); }
  .btn-toggle-start { color: #fff; border-color: var(--green); background: var(--green); }
  .btn-toggle-start:hover { opacity: .9; color: #fff; background: #047857; border-color: #047857; }
  .btn-toggle-stop { color: var(--red); border-color: rgba(220,38,38,.35); background: rgba(220,38,38,.06); }
  .btn-toggle-stop:hover { color: #fff; border-color: var(--red); background: var(--red); }

  .grid { display: flex; flex-direction: column; gap: 10px; }
  .tunnel-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, .04);
    transition: border-color .15s ease, box-shadow .15s ease;
  }
  .tunnel-card:hover { border-color: var(--accent); box-shadow: 0 4px 12px rgba(0, 43, 73, 0.08); }
  .tunnel-top {
    display: flex; flex-wrap: wrap; gap: 12px;
    align-items: center; justify-content: space-between;
  }
  .tunnel-info { min-width: 0; flex: 1; }
  .tunnel-name {
    font-size: 14px; font-weight: 600;
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap; color: var(--text);
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .dot-running { background: var(--green); box-shadow: 0 0 6px rgba(5,150,105,.55); }
  .dot-connecting { background: var(--amber); box-shadow: 0 0 6px rgba(217,119,6,.55); }
  .dot-stopped { background: #94a3b8; }

  .uri-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px; font-weight: 600;
    color: var(--accent); background: var(--surface-hover);
    border: 1px solid var(--border);
    padding: 2px 8px; border-radius: 5px;
    cursor: pointer; transition: .14s ease;
  }
  .uri-chip:hover { border-color: var(--accent); background: rgba(0,43,73,.06); }
  .uptime-tag { font-size: 11px; color: var(--muted); font-weight: 500; }

  .tunnel-meta {
    display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
    font-size: 12px; color: var(--muted);
    margin-top: 6px; padding-left: 16px;
  }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--subtle); }
  .sep { color: var(--border-strong); }
  .actions { display: flex; align-items: center; gap: 5px; flex-shrink: 0; }
  .last-log {
    margin-top: 9px; padding-top: 8px; padding-left: 16px;
    border-top: 1px solid var(--border);
    font-size: 11px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .empty {
    text-align: center; padding: 36px 20px;
    background: var(--surface);
    border: 1px dashed var(--border-strong); border-radius: var(--radius);
    color: var(--muted); font-size: 13px;
  }

  /* Modals */
  .backdrop {
    position: fixed; inset: 0; background: rgba(15, 23, 42, 0.55);
    backdrop-filter: blur(3px);
    display: none; align-items: center; justify-content: center;
    padding: 18px; z-index: 50;
  }
  .backdrop.open { display: flex; }
  .modal {
    background: var(--surface-solid); border: 1px solid var(--border);
    border-radius: 10px; width: 100%; max-width: 560px;
    max-height: 90vh; overflow-y: auto;
    padding: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, .25);
    color: var(--text);
  }
  .modal-hdr { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; padding-bottom: 10px; border-bottom: 1px solid var(--border); }
  .modal-hdr h2 { margin: 0; font-size: 15px; font-weight: 700; color: var(--text); }
  .close-btn {
    background: none; border: 1px solid var(--border); border-radius: 6px; color: var(--muted);
    font-size: 1.1rem; cursor: pointer; line-height: 1; padding: 3px 7px;
  }
  .close-btn:hover { color: var(--accent); border-color: var(--accent); }
  .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .full { grid-column: 1 / -1; }
  label { display: block; font-size: 12px; font-weight: 600; color: var(--subtle); margin-bottom: 5px; }
  input[type="text"], input[type="number"], input[type="password"], textarea {
    width: 100%; background: var(--input-bg); border: 1px solid var(--border);
    color: var(--text); border-radius: 6px; padding: 8px 10px;
    font-size: 13px; outline: none; transition: border-color .14s; font-family: inherit;
  }
  input:focus, textarea:focus { border-color: var(--accent); }
  .preset-row { display: flex; gap: 6px; margin-top: 6px; flex-wrap: wrap; }
  .preset {
    font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 5px;
    background: var(--surface-hover); border: 1px solid var(--border); color: var(--subtle); cursor: pointer;
  }
  .preset:hover { color: #fff; background: var(--accent); border-color: var(--accent); }
  .check-row { display: flex; align-items: center; gap: 8px; padding-top: 4px; }
  .check-row label { margin: 0; color: var(--text); font-size: 13px; cursor: pointer; font-weight: 500; }
  .modal-ftr { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border); }
  pre.codebox {
    background: var(--surface-hover); border: 1px solid var(--border);
    border-radius: 6px; padding: 12px; font-size: 12px;
    overflow-x: auto; max-height: 260px; color: var(--text);
    margin: 6px 0 14px; line-height: 1.45;
  }
  .toast {
    position: fixed; bottom: 20px; right: 20px; z-index: 100;
    background: #002b49; border: 1px solid #002b49;
    color: #fff; padding: 10px 16px; border-radius: 8px;
    font-size: 13px; font-weight: 500; box-shadow: 0 10px 25px rgba(0,0,0,.22);
    display: none;
  }
  .toast.show { display: block; }
  .proto-tag {
    font-size: 11px; font-weight: 600; letter-spacing: .03em; text-transform: uppercase;
    padding: 2px 6px; border-radius: 4px;
    background: var(--surface-hover); border: 1px solid var(--border); color: var(--muted);
  }
  .seg-tabs {
    display: inline-flex; background: var(--surface-hover); border: 1px solid var(--border);
    border-radius: 8px; padding: 4px; gap: 4px; margin-bottom: 14px;
  }
  .seg-tab {
    border: none; background: transparent; color: var(--muted);
    padding: 7px 14px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer;
    transition: .14s ease;
  }
  .seg-tab:hover { color: var(--accent); background: rgba(0,43,73,.06); }
  .seg-tab.active { background: var(--accent); color: #fff; box-shadow: 0 1px 2px rgba(0,0,0,.08); }
  body.oc-dark .seg-tab.active { color: #082f49; }
  .input-wrap { position: relative; display: flex; align-items: center; }
  .input-wrap input { padding-right: 36px; }
  .input-eye {
    position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
    background: none; border: none; color: var(--muted); cursor: pointer;
    padding: 4px; display: inline-flex; align-items: center; justify-content: center;
    border-radius: 6px;
  }
  .input-eye:hover { color: var(--accent); background: var(--surface-hover); }
  .login-wrap {
    min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
  }
  .login-card {
    width: 100%; max-width: 380px;
    background: var(--surface);
    border: 1px solid var(--border); border-radius: 10px;
    padding: 26px 24px; box-shadow: 0 12px 30px rgba(0, 43, 73, .1);
  }
  .login-card h1 { margin: 0 0 6px; font-size: 1.15rem; font-weight: 700; color: var(--accent); }
  .login-sub { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
  .login-err {
    display: none; margin-top: 10px; padding: 8px 10px; border-radius: 6px;
    background: rgba(220,38,38,.08); border: 1px solid rgba(220,38,38,.35);
    color: var(--red); font-size: 12px;
  }
  .login-hint { margin-top: 12px; font-size: 12px; color: var(--muted); text-align: center; }
  select {
    width: 100%; background: var(--input-bg); border: 1px solid var(--border);
    color: var(--text); border-radius: 6px; padding: 8px 10px;
    font-size: 13px; outline: none; transition: border-color .14s;
  }
  select:focus { border-color: var(--accent); }
  .view-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    margin-bottom: 14px;
  }
  .beta-pill {
    font-size: 10px; font-weight: 700; letter-spacing: .05em; text-transform: uppercase;
    padding: 1px 6px; border-radius: 999px;
    background: rgba(245, 158, 11, 0.16); border: 1px solid rgba(245, 158, 11, 0.45); color: #b45309;
  }
  .seg-tab.active .beta-pill { background: rgba(255,255,255,.18); border-color: rgba(255,255,255,.35); color: #fff; }
  .oc-card {
    background: var(--surface); backdrop-filter: blur(8px);
    border: 1px solid var(--border); border-radius: var(--radius);
    padding: 16px 18px; margin-bottom: 14px;
  }
  .oc-hdr {
    display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  }
  .oc-sub { font-size: 0.78rem; color: var(--muted); margin-top: 4px; }
  .global-row {
    display: grid; grid-template-columns: 1fr minmax(230px, 320px); gap: 14px; align-items: center;
  }
  .rule-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 13px 16px; display: flex; flex-wrap: wrap; gap: 12px;
    align-items: center; justify-content: space-between;
    transition: border-color .15s ease, opacity .15s ease;
  }
  .rule-card:hover { border-color: var(--border-strong); }
  .rule-card.disabled { opacity: 0.56; }
  .rule-left { display: flex; align-items: flex-start; gap: 12px; flex: 1; min-width: 240px; }
  .rule-title { font-size: 0.92rem; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .rule-patterns { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 7px; }
  .pat-chip {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.72rem; padding: 2px 7px; border-radius: 5px;
    background: #090d16; border: 1px solid var(--border); color: var(--subtle);
  }
  .target-pill {
    font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 5px;
    background: rgba(5, 150, 105, 0.1); border: 1px solid rgba(5, 150, 105, 0.3); color: #047857;
  }
  .target-pill.warn {
    background: rgba(245, 158, 11, 0.12); border-color: rgba(245, 158, 11, 0.4); color: #b45309;
  }
  .target-pill.direct {
    background: var(--surface-hover); border-color: var(--border); color: var(--subtle);
  }
  .target-pill.block {
    background: rgba(220, 38, 38, 0.1); border-color: rgba(220, 38, 38, 0.35); color: var(--red);
  }
  .target-pill.group {
    background: rgba(0, 43, 73, 0.09); border-color: rgba(0, 43, 73, 0.3); color: var(--accent);
  }
  .oc-mode-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    margin-top: 12px; padding-top: 12px; border-top: 1px solid rgba(39,53,73,.6);
  }
  .oc-mode-tabs {
    display: inline-flex; gap: 4px; background: #090d16; border: 1px solid var(--border);
    padding: 3px; border-radius: 9px;
  }
  .oc-mode-btn {
    border: none; background: transparent; color: var(--muted); font-size: 0.78rem; font-weight: 600;
    padding: 5px 12px; border-radius: 6px; cursor: pointer; transition: .15s;
  }
  .oc-mode-btn:hover { color: var(--text); }
  .oc-mode-btn.active { background: rgba(56,189,248,.18); color: var(--accent); box-shadow: inset 0 0 0 1px rgba(56,189,248,.4); }
  .oc-mode-btn.active.mode-global { background: rgba(168,85,247,.18); color: #d8b4fe; box-shadow: inset 0 0 0 1px rgba(168,85,247,.45); }
  .oc-mode-btn.active.mode-direct { background: rgba(245,158,11,.16); color: #fcd34d; box-shadow: inset 0 0 0 1px rgba(245,158,11,.42); }
  .oc-metrics {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin-top: 12px;
  }
  .oc-metric {
    background: #090d16; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px;
  }
  .oc-metric-lbl { font-size: 0.67rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .oc-metric-val { font-size: 0.92rem; font-weight: 700; color: var(--text); margin-top: 2px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .chk-list {
    display: flex; flex-direction: column; gap: 6px; max-height: 210px; overflow-y: auto;
    background: var(--surface-hover); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px;
  }
  .chk-item {
    display: flex; align-items: center; gap: 8px; font-size: 0.83rem; cursor: pointer; padding: 3px 2px;
  }
  .chk-item input { width: auto; accent-color: var(--accent); cursor: pointer; }
  .switch {
    position: relative; display: inline-block; width: 38px; height: 22px; flex-shrink: 0; margin-top: 2px;
  }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; cursor: pointer; inset: 0;
    background: #cbd5e1; border: 1px solid var(--border-strong);
    transition: .18s; border-radius: 999px;
  }
  .slider:before {
    position: absolute; content: ""; height: 14px; width: 14px; left: 3px; top: 3px;
    background: #fff; transition: .18s; border-radius: 50%;
  }
  .switch input:checked + .slider { background: var(--accent); border-color: var(--accent); }
  .switch input:checked + .slider:before { transform: translateX(16px); background: #fff; }
  .net-toolbar {
    display: grid; grid-template-columns: 1fr 200px 180px auto; gap: 8px; align-items: center;
    margin-bottom: 12px;
  }
  .net-summary {
    display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 12px;
  }
  .net-chip {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 0.75rem; padding: 4px 10px; border-radius: 999px;
    background: var(--surface); border: 1px solid var(--border); color: var(--subtle);
    cursor: pointer; transition: .14s ease;
  }
  .net-chip:hover, .net-chip.active { border-color: var(--accent); color: var(--accent); background: rgba(56,189,248,.1); }
  .net-chip b { color: var(--accent); }
  .net-table-wrap {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    overflow-x: auto;
  }
  table.net-table {
    width: 100%; border-collapse: collapse; font-size: 0.76rem; table-layout: fixed; min-width: 680px;
  }
  .net-table th {
    text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .04em;
    color: var(--muted); font-weight: 700; padding: 9px 10px;
    border-bottom: 1px solid var(--border); background: var(--surface-hover);
  }
  .net-table td {
    padding: 7px 10px; border-bottom: 1px solid var(--border);
    vertical-align: middle; color: var(--text);
  }
  .net-table tr:last-child td { border-bottom: none; }
  .net-table tbody tr { cursor: pointer; }
  .net-table tbody tr:hover td { background: var(--surface-hover); }
  .detail-list { display: flex; flex-direction: column; gap: 10px; }
  .detail-item {
    background: var(--surface-hover); border: 1px solid var(--border); border-radius: 6px; padding: 9px 12px;
  }
  .detail-lbl { font-size: 0.7rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-bottom: 3px; }
  .detail-val { font-size: 0.84rem; color: var(--text); word-break: break-all; }
  .net-host-wrap { display: flex; align-items: baseline; min-width: 0; }
  .net-host {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.71rem; color: var(--text);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; cursor: pointer;
  }
  .net-host:hover { color: var(--accent); }
  .net-port { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.68rem; color: var(--muted); flex-shrink: 0; }
  .net-rule-cell { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-size: 0.74rem; font-weight: 500; }
  .net-table .target-pill {
    display: inline-block; max-width: 100%;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    vertical-align: middle; font-size: 0.71rem;
  }
  .ping-badge {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.68rem; padding: 1px 5px; border-radius: 4px; margin-left: 4px; font-weight: 600;
    background: rgba(5,150,105,.12); color: #047857;
  }
  .ping-badge.med { background: rgba(245,158,11,.15); color: #b45309; }
  .ping-badge.bad { background: rgba(220,38,38,.12); color: #dc2626; }
  body.oc-dark .ping-badge { background: rgba(34,197,94,.14); color: #86efac; }
  body.oc-dark .ping-badge.med { background: rgba(245,158,11,.15); color: #fcd34d; }
  body.oc-dark .ping-badge.bad { background: rgba(239,68,68,.15); color: #fca5a5; }
  .oc {
    --font-family-base: "Segoe UI", Roboto, "Helvetica Neue", Arial, "Noto Sans", sans-serif;
    --font-family-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    padding: 12px;
    border: 1px solid var(--border-light);
    box-shadow: var(--shadow-sm);
  }
  .oc[data-darkmode="true"] {
    --bg-white: #111827;
    --bg-light: #0b1120;
    --bg-gray: #1e293b;
    --text-primary: #e2e8f0;
    --text-secondary: #94a3b8;
    --text-title: #f1f5f9;
    --select-hover: #1e293b;
    --border-color: #475569;
    --border-light: #273549;
    --hover-bg: #1e293b;
    --primary-color: #0ea5e9;
    --success-color: #22c55e;
    border-color: #273549;
  }
  .oc-section-card {
    background: var(--bg-white);
    border: 1px solid var(--border-light);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-sm);
    padding: 14px;
    margin-top: 12px;
  }
  .oc-section-hdr {
    display: flex; align-items: center; justify-content: space-between;
    gap: 10px; flex-wrap: wrap; margin-bottom: 12px; padding-bottom: 8px;
    border-bottom: 1px solid var(--border-light);
  }
  .oc-section-title {
    font-size: 14px; font-weight: 700; color: var(--text-title);
    display: flex; align-items: center; gap: 8px;
  }
  .oc-row-list { display: flex; flex-direction: column; gap: 8px; }
  .oc-row-item {
    background: var(--bg-gray);
    border: 1px solid var(--border-light);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex; flex-wrap: wrap; gap: 10px;
    align-items: center; justify-content: space-between;
    transition: all var(--transition-fast);
  }
  .oc-row-item:hover { border-color: var(--primary-color); box-shadow: var(--shadow-sm); }
  .oc-row-item.disabled { opacity: 0.56; }
  .oc-badge {
    font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 4px;
    background: var(--bg-white); border: 1px solid var(--border-light); color: var(--text-secondary);
  }
  .oc-badge.ok { color: var(--success-color); border-color: rgba(5,150,105,.35); background: rgba(5,150,105,.08); }
  .oc-badge.warn { color: #b45309; border-color: rgba(245,158,11,.4); background: rgba(245,158,11,.1); }
  .oc-badge.err { color: var(--error-color); border-color: rgba(220,38,38,.35); background: rgba(220,38,38,.08); }
  .oc-chip-row { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
  .oc-chip {
    font-family: var(--font-family-mono); font-size: 11px; padding: 2px 6px;
    border-radius: 4px; background: var(--bg-white); border: 1px solid var(--border-light);
    color: var(--text-primary);
  }
  .oc-btn-navy {
    background: var(--primary-color); color: #fff; border: 1px solid var(--primary-color);
    border-radius: var(--radius-sm); padding: 6px 12px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: all var(--transition-fast); display: inline-flex; align-items: center; gap: 5px;
  }
  .oc-btn-navy:hover { opacity: .9; }
  .oc-btn-outline {
    background: var(--bg-white); color: var(--text-primary); border: 1px solid var(--border-light);
    border-radius: var(--radius-sm); padding: 5px 10px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: all var(--transition-fast); display: inline-flex; align-items: center; gap: 5px;
  }
  .oc-btn-outline:hover { border-color: var(--primary-color); color: var(--primary-color); }
  .oc-select-sm {
    height: 30px; min-width: 175px; max-width: 240px; padding: 4px 10px; font-size: 12px;
    border-radius: var(--radius-sm); border: 1px solid var(--border-light);
    background: var(--bg-white); color: var(--text-primary); width: auto;
  }
  .oc-empty {
    text-align: center; padding: 22px 14px; font-size: 13px; color: var(--text-secondary);
    background: var(--bg-gray); border: 1px dashed var(--border-color); border-radius: var(--radius-md);
  }
  @media (max-width: 760px) {
    .net-toolbar { grid-template-columns: 1fr; }
    .oc-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .oc-dual { grid-template-columns: 1fr; }
    .oc-btn-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 640px) {
    .global-row { grid-template-columns: 1fr; }
    .form-grid { grid-template-columns: 1fr; }
    .tunnel-top { flex-direction: column; align-items: stretch; }
    .actions { justify-content: flex-start; padding-left: 16px; }
  }
</style>
</head>
<body>
<?php if (!isAuthenticated()): ?>
<div class="login-wrap">
  <div class="login-card">
    <div style="display:flex; align-items:center; gap:9px; margin-bottom:6px;">
      <img src="assets/openclash/img/openclash.png" width="24" height="24" alt="" style="border-radius:6px;">
      <h1 style="margin:0;">OpenClash Manager</h1>
    </div>
    <p class="login-sub">Ingresa tu contraseña para administrar los túneles.</p>
    <form id="login-form" onsubmit="doLogin(event)">
      <label for="login-pass">Contraseña</label>
      <div class="input-wrap">
        <input type="password" id="login-pass" required autofocus placeholder="Contraseña de acceso">
        <button type="button" class="input-eye" onclick="toggleInputVis('login-pass', this)" title="Mostrar / ocultar">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
        </button>
      </div>
      <div class="login-err" id="login-err"></div>
      <div style="margin-top:16px;">
        <button type="submit" class="btn btn-primary" id="login-btn" style="width:100%; height:36px;">Entrar</button>
      </div>
      <?php if (verifyPanelPassword(SOCKS_DEFAULT_PASS)): ?>
        <div class="login-hint">Contraseña inicial por defecto: <span class="mono">123</span></div>
      <?php endif; ?>
    </form>
  </div>
</div>
<script>
function toggleInputVis(id, btn) {
  const el = document.getElementById(id);
  el.type = el.type === 'password' ? 'text' : 'password';
  if (btn) btn.style.color = el.type === 'text' ? 'var(--accent)' : '';
}
async function doLogin(ev) {
  ev.preventDefault();
  const btn = document.getElementById('login-btn');
  const err = document.getElementById('login-err');
  err.style.display = 'none';
  btn.disabled = true;
  try {
    const res = await fetch('?api=login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: document.getElementById('login-pass').value})
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || 'Error al iniciar sesión');
    }
    location.reload();
  } catch (e) {
    err.textContent = e.message;
    err.style.display = 'block';
    btn.disabled = false;
  }
}
</script>
</body>
</html>
<?php exit; endif; ?>
<div class="container">
  <div class="header">
    <div class="title-wrap">
      <img src="assets/openclash/img/openclash.png" width="24" height="24" alt="OpenClash" style="border-radius:5px; background:rgba(255,255,255,.12); padding:2px;">
      <h1>OpenClash Manager · PC</h1>
      <span class="summary-pill">
        <span><b id="stat-running">0</b> activos</span>
        <span class="sep" style="color:rgba(255,255,255,.35);">·</span>
        <span><b id="stat-total">0</b> total</span>
        <span id="stat-stopped" style="display:none">0</span>
      </span>
    </div>
    <div style="display:flex; gap:6px; align-items:center;">
      <button class="btn btn-icon" onclick="toggleOcTheme()" title="Cambiar tema Light / Dark">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>
      </button>
      <button class="btn btn-icon" onclick="refreshList()" title="Actualizar">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
      </button>
      <button class="btn btn-icon" onclick="openPassModal()" title="Cambiar contraseña de acceso">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
      </button>
      <button class="btn btn-icon" onclick="doLogout()" title="Cerrar sesión">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
      </button>
      <button class="btn btn-primary btn-sm" onclick="openFormModal()">+ Nuevo Server</button>
    </div>
  </div>

  <div class="view-bar">
    <div class="seg-tabs" style="margin-bottom:0; max-width:100%; overflow-x:auto; flex-wrap:wrap;">
      <button type="button" class="seg-tab active" id="vtab-openclash" onclick="switchView('openclash')" style="display:inline-flex;align-items:center;gap:7px;">
        <span class="dot dot-stopped" id="oc-tab-dot"></span>
        <span>Overviews</span>
      </button>
      <button type="button" class="seg-tab" id="vtab-settings" onclick="switchView('settings')">Plugin Settings</button>
      <button type="button" class="seg-tab" id="vtab-overwrite" onclick="switchView('overwrite')">Overwrite Settings</button>
      <button type="button" class="seg-tab" id="vtab-subscribe" onclick="switchView('subscribe')">Config Subscribe</button>
      <button type="button" class="seg-tab" id="vtab-config" onclick="switchView('config')">Config Manage</button>
      <button type="button" class="seg-tab" id="vtab-servers" onclick="switchView('servers')">Servidores (<span id="tab-srv-count">0</span>)</button>
      <button type="button" class="seg-tab" id="vtab-logs" onclick="switchView('logs')">Server Logs</button>
    </div>
    <span class="summary-pill" id="oc-mini-pill" style="display:none;">
      <span>Gateway:</span>
      <button class="uri-chip" id="oc-mini-chip" onclick="copyRaw(this.dataset.uri)" data-uri=""></button>
    </span>
  </div>

  <div id="view-servers" style="display:none;">
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:10px; flex-wrap:wrap;">
      <span class="summary-pill">Puentes locales SSH (-D) y Xray (VLESS / Trojan / VMess URI o JSON)</span>
      <div style="display:flex; gap:6px; flex-wrap:wrap;">
        <button type="button" class="btn btn-sm" onclick="openYamlEditorModal('servers')">✎ Editar Servers YAML</button>
        <button type="button" class="btn btn-primary btn-sm" onclick="openFormModal()">+ Nuevo Server</button>
      </div>
    </div>
    <div class="grid" id="tunnel-list"></div>
  </div>

  <div id="view-openclash" style="display:none;">
    <div class="oc" id="oc-root">
      <div id="oc-gateway-card"></div>

      <div class="myip-main-card" style="margin-top:12px;">
        <div class="myip-content-grid">
          <div class="myip-ip-section">
            <div class="myip-section-title" style="font-size:16px; margin:4px 6px; padding-bottom:8px;">
              <span>My IP (Salida del Gateway PC)</span>
              <div class="myip-toolbar">
                <button type="button" class="oc-btn-navy" id="oc-myip-btn" onclick="checkMyIp()">Consultar IP</button>
              </div>
            </div>
            <div class="myip-ip-list" style="grid-template-columns:1fr;" id="oc-myip-box"></div>
          </div>
          <div class="myip-check-section">
            <div class="myip-section-title" style="font-size:16px; margin:4px 6px; padding-bottom:8px;">
              <span>Website Check</span>
              <div class="myip-toolbar">
                <button type="button" class="oc-btn-outline" id="oc-webchk-btn" onclick="checkWebsites()">⚡ Test Sitios</button>
              </div>
            </div>
            <div class="myip-check-list" id="oc-webchk-box">
              <div class="myip-check-item" style="min-height:66px; padding:8px;"><div class="ip-state_title">Google</div><div class="myip-status-result" style="min-height:auto;"><span class="sk-load-success">Listo</span></div></div>
              <div class="myip-check-item" style="min-height:66px; padding:8px;"><div class="ip-state_title">YouTube</div><div class="myip-status-result" style="min-height:auto;"><span class="sk-load-success">Listo</span></div></div>
              <div class="myip-check-item" style="min-height:66px; padding:8px;"><div class="ip-state_title">GitHub</div><div class="myip-status-result" style="min-height:auto;"><span class="sk-load-success">Listo</span></div></div>
              <div class="myip-check-item" style="min-height:66px; padding:8px;"><div class="ip-state_title">Cloudflare</div><div class="myip-status-result" style="min-height:auto;"><span class="sk-load-success">Listo</span></div></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
  <!-- 2. PLUGIN SETTINGS (todas las pestañas reales de settings.lua) -->
  <div id="view-settings" style="display:none;">
    <div class="oc">
      <div class="oc-section-card" style="margin-top:0;">
        <div class="oc-section-hdr">
          <div class="oc-section-title">
            <span>Plugin Settings · OpenClash v0.47.110</span>
            <span class="oc-badge" id="ps-active-profile-badge">default</span>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-primary btn-sm" id="ps-save-btn" onclick="savePluginSettings()">Commit &amp; Apply Settings</button>
          </div>
        </div>

        <div class="seg-tabs" style="margin-bottom:14px; max-width:100%; overflow-x:auto; flex-wrap:wrap;">
          <button type="button" class="seg-tab active" id="pstab-op" onclick="switchPluginTab('op')">Operation Mode</button>
          <button type="button" class="seg-tab" id="pstab-traffic" onclick="switchPluginTab('traffic')">Traffic Control</button>
          <button type="button" class="seg-tab" id="pstab-dns" onclick="switchPluginTab('dns')">DNS Settings</button>
          <button type="button" class="seg-tab" id="pstab-bw" onclick="switchPluginTab('bw')">Black&amp;White</button>
          <button type="button" class="seg-tab" id="pstab-dash" onclick="switchPluginTab('dash')">Dashboard Settings</button>
          <button type="button" class="seg-tab" id="pstab-ipv6" onclick="switchPluginTab('ipv6')">IPv6 Settings</button>
          <button type="button" class="seg-tab" id="pstab-geo" onclick="switchPluginTab('geo')">Rules &amp; GEO Update</button>
          <button type="button" class="seg-tab" id="pstab-auto" onclick="switchPluginTab('auto')">Auto Restart</button>
          <button type="button" class="seg-tab" id="pstab-dev" onclick="switchPluginTab('dev')">Developer &amp; Debug</button>
        </div>

        <!-- Operation Mode -->
        <div id="ps-pane-op" class="form-grid">
          <div>
            <label>Proxy Mode</label>
            <select id="ps-proxy-mode">
              <option value="rule">Rule Proxy Mode</option>
              <option value="global">Global Proxy Mode</option>
              <option value="direct">Direct Proxy Mode</option>
            </select>
          </div>
          <div>
            <label>Log Level (Xray Core)</label>
            <select id="ps-log-level">
              <option value="warning">warning (Recomendado)</option>
              <option value="info">info</option>
              <option value="debug">debug</option>
              <option value="error">error</option>
              <option value="none">none</option>
            </select>
          </div>
          <div>
            <label>Delay Start (s)</label>
            <input type="number" id="ps-delay-start" min="0" value="0">
          </div>
          <div>
            <label>Log Size (KB)</label>
            <input type="number" id="ps-log-size" min="64" value="1024">
          </div>
          <div class="full" style="display:flex; flex-direction:column; gap:8px; padding-top:4px;">
            <div class="check-row"><input type="checkbox" id="ps-udp"><label for="ps-udp">Proxy UDP Traffics</label></div>
            <div class="check-row"><input type="checkbox" id="ps-sniffer"><label for="ps-sniffer">Enable Sniffer (TLS/HTTP/QUIC)</label></div>
            <div class="check-row"><input type="checkbox" id="ps-auto-sys"><label for="ps-auto-sys">Sincronizar Proxy del Sistema (GNOME / PC)</label></div>
          </div>
        </div>

        <!-- Traffic Control -->
        <div id="ps-pane-traffic" class="form-grid" style="display:none;">
          <div>
            <label>China IP Route</label>
            <select id="ps-china-ip">
              <option value="0">Disable</option>
              <option value="1">Bypass Mainland China</option>
              <option value="2">Bypass Overseas</option>
            </select>
          </div>
          <div>
            <label>Mix/SOCKS Listen IP (Intranet / LAN)</label>
            <input type="text" id="ps-listen-host" placeholder="127.0.0.1">
          </div>
          <div class="full" style="display:flex; flex-direction:column; gap:8px;">
            <div class="check-row"><input type="checkbox" id="ps-disable-quic"><label for="ps-disable-quic">Disable QUIC (Rechazar UDP:443 en YouTube/Chrome)</label></div>
            <div class="check-row"><input type="checkbox" id="ps-bypass-lan"><label for="ps-bypass-lan">Bypass LAN / Redes Privadas (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)</label></div>
            <div class="check-row"><input type="checkbox" id="ps-router-self"><label for="ps-router-self">Router-Self Proxy</label></div>
            <div class="check-row"><input type="checkbox" id="ps-skip-proxy"><label for="ps-skip-proxy">Skip Proxy Address (Evitar bucle hacia el VPS)</label></div>
            <div class="check-row"><input type="checkbox" id="ps-common-only"><label for="ps-common-only">Common Ports Proxy Mode (Solo puertos comunes, bloquea P2P)</label></div>
          </div>
          <div class="full">
            <label>Lista de Common Ports</label>
            <input type="text" id="ps-common-ports" placeholder="21,22,23,53,80,123,143,443,465,587,853,993,995,8080,8443">
          </div>
        </div>

        <!-- DNS Settings -->
        <div id="ps-pane-dns" class="form-grid" style="display:none;">
          <div>
            <label>Specify Upstream DNS Server</label>
            <input type="text" id="ps-dns-server" placeholder="1.1.1.1">
            <div class="preset-row">
              <span class="preset" onclick="document.getElementById('ps-dns-server').value='1.1.1.1'">1.1.1.1</span>
              <span class="preset" onclick="document.getElementById('ps-dns-server').value='8.8.8.8'">8.8.8.8</span>
              <span class="preset" onclick="document.getElementById('ps-dns-server').value='9.9.9.9'">9.9.9.9</span>
            </div>
          </div>
          <div>
            <label>Fake-IP Range (IPv4 CIDR)</label>
            <input type="text" id="ps-fakeip-range" value="198.18.0.1/16">
          </div>
          <div class="full">
            <div class="check-row"><input type="checkbox" id="ps-respect"><label for="ps-respect">DNS Proxy Respect Rules (respect-rules)</label></div>
          </div>
          <div class="full">
            <label>Custom Domain DNS Bypass (Lista directa sin proxy, uno por línea)</label>
            <textarea id="ps-custom-dns-bypass" rows="5" placeholder="ntp.org&#10;mi-red-local.lan"></textarea>
          </div>
          <div class="full">
            <button type="button" class="btn btn-sm" onclick="flushDnsCache()">↻ Flush DNS Cache</button>
          </div>
        </div>

        <!-- Black&White -->
        <div id="ps-pane-bw" class="form-grid" style="display:none;">
          <div>
            <label>Access Control Mode</label>
            <select id="ps-wan-ac-mode">
              <option value="0">Black List Mode (Bypass IPs/Ports listados)</option>
              <option value="1">White List Mode</option>
            </select>
          </div>
          <div>
            <label>WAN Bypassed Port List (separados por espacio o coma)</label>
            <input type="text" id="ps-wan-black-ports" placeholder="Ej. 22 3389 51820">
          </div>
          <div class="full">
            <label>WAN Bypassed Host / IP-CIDR List (siempre directo sin proxy)</label>
            <textarea id="ps-wan-black-ips" rows="5" placeholder="192.168.100.0/24&#10;1.0.0.1"></textarea>
          </div>
        </div>

        <!-- Dashboard Settings -->
        <div id="ps-pane-dash" class="form-grid" style="display:none;">
          <div>
            <label>Default Dashboard</label>
            <select id="ps-default-dash">
              <option value="zashboard">Zashboard</option>
              <option value="metacubexd">Metacubexd</option>
              <option value="yacd">Yacd</option>
              <option value="dashboard">Dashboard (Razord)</option>
            </select>
          </div>
          <div>
            <label>Control Panel Port (cn_port Clash API)</label>
            <input type="number" id="ps-cn-port" min="1024" max="65535" value="9090">
          </div>
          <div>
            <label>Internal Xray gRPC API Port</label>
            <input type="number" id="ps-api-port" min="1024" max="65535" value="10085">
          </div>
          <div>
            <label>Dashboard Secret</label>
            <input type="text" id="ps-secret" placeholder="Sin clave">
          </div>
          <div>
            <label>Public Dashboard Domain (Opcional)</label>
            <input type="text" id="ps-db-domain" placeholder="example.com">
          </div>
          <div>
            <label>Public Dashboard Port (0 = OFF)</label>
            <input type="number" id="ps-db-port" min="0" max="65535" value="0">
          </div>
          <div class="check-row" style="align-self:end; padding-bottom:6px;">
            <input type="checkbox" id="ps-db-ssl"><label for="ps-db-ssl">Public Dashboard SSL Enabled</label>
          </div>
        </div>

        <!-- IPv6 Settings -->
        <div id="ps-pane-ipv6" class="form-grid" style="display:none;">
          <div class="full" style="display:flex; flex-direction:column; gap:10px;">
            <div class="check-row"><input type="checkbox" id="ps-ipv6"><label for="ps-ipv6">Proxy IPv6 Traffic</label></div>
            <div class="check-row"><input type="checkbox" id="ps-ipv6-dns"><label for="ps-ipv6-dns">IPv6 DNS Resolve</label></div>
          </div>
        </div>

        <!-- GEO & Rules Update -->
        <div id="ps-pane-geo" class="form-grid" style="display:none;">
          <div class="oc-row-item">
            <div><b>GeoIP.dat</b><div class="oc-sub" id="ps-geoip-info">--</div></div>
          </div>
          <div class="oc-row-item">
            <div><b>GeoSite.dat</b><div class="oc-sub" id="ps-geosite-info">--</div></div>
          </div>
          <div>
            <label>Custom GeoIP.dat URL</label>
            <input type="text" id="ps-geoip-url">
          </div>
          <div>
            <label>Custom GeoSite.dat URL</label>
            <input type="text" id="ps-geosite-url">
          </div>
          <div class="full" style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="btn btn-primary btn-sm" id="ps-geo-btn" onclick="updateGeoNow()">↻ Update GeoIP &amp; GeoSite Now</button>
            <button type="button" class="btn btn-sm" onclick="applyReyreTemplate('reyre-k')">↻ Aplicar Pack REYRE-K</button>
            <button type="button" class="btn btn-sm" onclick="applyReyreTemplate('reyre-s')">↻ Aplicar Pack REYRE-S</button>
          </div>
        </div>

        <!-- Auto Restart -->
        <div id="ps-pane-auto" class="form-grid" style="display:none;">
          <div class="full"><div class="check-row"><input type="checkbox" id="ps-auto-restart"><label for="ps-auto-restart">Auto Restart OpenClash Core</label></div></div>
          <div>
            <label>Restart Time (Every Week)</label>
            <select id="ps-restart-week">
              <option value="*">Every Day</option>
              <option value="1">Every Monday</option>
              <option value="2">Every Tuesday</option>
              <option value="3">Every Wednesday</option>
              <option value="4">Every Thursday</option>
              <option value="5">Every Friday</option>
              <option value="6">Every Saturday</option>
              <option value="0">Every Sunday</option>
            </select>
          </div>
          <div>
            <label>Restart Hour (0-23)</label>
            <input type="number" id="ps-restart-hour" min="0" max="23" value="4">
          </div>
        </div>

        <!-- Developer & Debug -->
        <div id="ps-pane-dev" style="display:none;">
          <div style="display:flex; gap:8px; margin-bottom:10px; flex-wrap:wrap;">
            <button type="button" class="btn btn-primary btn-sm" onclick="loadDebugSnapshot()">Generar Debug Report</button>
            <button type="button" class="btn btn-sm" onclick="window.open('?api=router_debug_snapshot&download=1','_blank')">Descargar Debug .log</button>
            <button type="button" class="btn btn-sm" onclick="copyText('ps-debug-box')">Copiar Debug</button>
          </div>
          <pre class="codebox" id="ps-debug-box" style="max-height:360px;">Pulsa "Generar Debug Report" para inspeccionar el estado completo de OpenClash y Xray JSON.</pre>
        </div>
      </div>
    </div>
  </div>

  <!-- 3. OVERWRITE SETTINGS (config-overwrite.lua completo) -->
  <div id="view-overwrite" style="display:none;">
    <div class="oc">
      <div class="oc-section-card" style="margin-top:0;">
        <div class="oc-section-hdr">
          <div class="oc-section-title">
            <span>Overwrite Settings · Sobreescritura en Vivo</span>
          </div>
          <button type="button" class="btn btn-primary btn-sm" onclick="saveOverwriteSettings()">Guardar Overwrite Settings</button>
        </div>
        <div class="seg-tabs" style="margin-bottom:14px; max-width:100%; overflow-x:auto;">
          <button type="button" class="seg-tab active" id="owtab-gen" onclick="switchOwTab('gen')">General Settings</button>
          <button type="button" class="seg-tab" id="owtab-dns" onclick="switchOwTab('dns')">DNS &amp; Custom Hosts</button>
          <button type="button" class="seg-tab" id="owtab-meta" onclick="switchOwTab('meta')">Meta / Smart Settings</button>
          <button type="button" class="seg-tab" id="owtab-rules" onclick="switchOwTab('rules')">Rules Setting</button>
        </div>

        <div id="ow-pane-gen" class="form-grid">
          <div><label>SOCKS5 Port</label><input type="number" id="ow-socks-port" min="1024" max="65535" value="1070"></div>
          <div><label>HTTP(S) / Mix Port (0 = OFF)</label><input type="number" id="ow-http-port" min="0" max="65535" value="7890"></div>
          <div><label>Mix/SOCKS Auth Username (Opcional)</label><input type="text" id="ow-auth-user" placeholder="Vacío = sin clave"></div>
          <div><label>Mix/SOCKS Auth Password (Opcional)</label><input type="text" id="ow-auth-pass" placeholder="Contraseña"></div>
          <div><label>URL-Test Tolerance (ms)</label><input type="number" id="ow-tolerance" min="0" value="0"></div>
          <div><label>URL-Test Interval (s)</label><input type="number" id="ow-interval" min="10" value="30"></div>
          <div class="full">
            <label>URL-Test Address Modify</label>
            <input type="text" id="ow-test-url" placeholder="https://www.gstatic.com/generate_204">
          </div>
        </div>

        <div id="ow-pane-dns" class="form-grid" style="display:none;">
          <div>
            <label>Fake-IP-Filter Mode</label>
            <select id="ow-fakeip-mode">
              <option value="blacklist">Blacklist Mode</option>
              <option value="whitelist">Whitelist Mode</option>
              <option value="rule">Rule Mode</option>
            </select>
          </div>
          <div class="full">
            <label>Custom Hosts (uno por línea: IP dominio, ej. 127.0.0.1 mi.dev.local)</label>
            <textarea id="ow-custom-hosts" rows="7" placeholder="127.0.0.1 mi-servidor.local&#10;192.168.1.10 router.lan" style="font-family: ui-monospace, Menlo, monospace; font-size:12px;"></textarea>
          </div>
        </div>

        <div id="ow-pane-meta" class="form-grid" style="display:none;">
          <div>
            <label>Global User-Agent</label>
            <select id="ow-global-ua">
              <option value="0">Disable</option>
              <option value="clash.meta/1.19.20">clash.meta/1.19.20</option>
              <option value="clash-verge/v2.4.5">clash-verge/v2.4.5</option>
              <option value="Clash">Clash</option>
            </select>
          </div>
          <div>
            <label>Geodata Loader Mode</label>
            <select id="ow-geo-loader">
              <option value="standard">Standard</option>
              <option value="memconservative">Memconservative</option>
            </select>
          </div>
          <div class="full" style="display:flex; flex-direction:column; gap:8px;">
            <div class="check-row"><input type="checkbox" id="ow-tcp-concurrent"><label for="ow-tcp-concurrent">Enable TCP Concurrent</label></div>
            <div class="check-row"><input type="checkbox" id="ow-unified-delay"><label for="ow-unified-delay">Enable Unified Delay</label></div>
          </div>
        </div>

        <div id="ow-pane-rules" style="display:none;">
          <label>Custom Rules Overwrite (Prioridad máxima, formato Clash línea por línea)</label>
          <textarea id="ps-overwrite-rules" rows="10" placeholder="DOMAIN-SUFFIX,chatgpt.com,Proxy&#10;DOMAIN-KEYWORD,whatsapp,DIRECT&#10;IP-CIDR,1.1.1.1/32,DIRECT" style="font-family: ui-monospace, Menlo, monospace; font-size:12px;"></textarea>
        </div>
      </div>
    </div>
  </div>

  <!-- 4. CONFIG SUBSCRIBE (config-subscribe.lua completo) -->
  <div id="view-subscribe" style="display:none;">
    <div class="oc">
      <div class="oc-section-card" style="margin-top:0;">
        <div class="oc-section-hdr">
          <div class="oc-section-title"><span>Config Subscribe · Suscripciones Clash YAML</span></div>
          <div style="display:flex; gap:8px; align-items:center;">
            <label class="check-row" style="margin:0;"><input type="checkbox" id="sub-auto-upd" onchange="savePluginSettingsQuick()"><span>Auto Update</span></label>
            <input type="number" id="sub-interval" value="60" min="5" style="width:76px; height:28px;" title="Intervalo (min)">
          </div>
        </div>
        <div class="form-grid" style="margin-bottom:14px;">
          <div>
            <label>Config Alias / Nombre Perfil *</label>
            <input type="text" id="sub-name" placeholder="Mi Proveedor Clash">
          </div>
          <div>
            <label>Subscribe Address (URL Clash YAML) *</label>
            <input type="text" id="sub-url" placeholder="https://example.com/sub.yaml">
          </div>
          <div class="full" style="display:flex; justify-content:flex-end;">
            <button type="button" class="btn btn-primary btn-sm" onclick="saveSubscription()">+ Add Config Subscription</button>
          </div>
        </div>
        <div class="oc-row-list" id="ps-subs-list"></div>
      </div>
    </div>
  </div>

  <!-- 5. CONFIG MANAGE (config.lua completo) -->
  <div id="view-config" style="display:none;">
    <div class="oc">
      <div class="oc-section-card" style="margin-top:0;">
        <div class="oc-section-hdr">
          <div class="oc-section-title"><span>Config Manage · Perfiles &amp; Backups</span></div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <label class="btn btn-primary btn-sm" style="margin:0; cursor:pointer;">
              ↑ Upload Config (.yaml)
              <input type="file" id="cm-yaml-upload" accept=".yaml,.yml,.txt" style="display:none;" onchange="uploadLocalYamlFile(event)">
            </label>
            <button type="button" class="btn btn-sm" onclick="openProfileModal()">+ Guardar Perfil Actual</button>
            <button type="button" class="btn btn-sm" onclick="window.open('?api=router_backup_export&download=1','_blank')">⬇ Backup Completo (.json)</button>
            <label class="btn btn-sm" style="margin:0; cursor:pointer;">
              ⬆ Restore Backup (.json)
              <input type="file" accept=".json" style="display:none;" onchange="restoreBackupFile(event)">
            </label>
          </div>
        </div>
        <div class="net-table-wrap">
          <table class="net-table">
            <thead>
              <tr>
                <th>Config File</th>
                <th>Estado</th>
                <th>Reglas / Grupos</th>
                <th>Modificado</th>
                <th>Acciones</th>
              </tr>
            </thead>
            <tbody id="cm-profiles-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="oc-section-card">
        <div class="oc-section-hdr" style="margin-bottom:8px;">
          <div class="oc-section-title">
            <span>Regla Global (MATCH)</span>
            <span class="oc-badge">También seleccionable en Yacd / Metacubexd (#/proxies)</span>
          </div>
        </div>
        <select id="oc-global-select" class="config-select" onchange="saveGlobalTarget()"></select>
      </div>

      <div class="oc-section-card">
        <div class="oc-section-hdr">
          <div class="oc-section-title">
            <span>Proxy Groups (Failover / Load Balance)</span>
            <span class="oc-badge">Con latencia generate_204</span>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="oc-btn-outline" id="oc-ping-btn" onclick="pingAllTunnels()">⚡ Ping Servers</button>
            <button type="button" class="oc-btn-navy" onclick="openGroupModal()">+ Nuevo Grupo</button>
          </div>
        </div>
        <div class="oc-row-list" id="oc-groups-list"></div>
      </div>

      <div class="oc-section-card">
        <div class="oc-section-hdr">
          <div class="oc-section-title">
            <span>Reglas por Servicio / Categoría</span>
            <span class="oc-badge">Selecciona qué servidor aplica aquí o en Yacd (#/proxies)</span>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="oc-btn-outline" onclick="openYamlEditorModal('rules')">✎ Editar Reglas YAML</button>
            <button type="button" class="oc-btn-navy" onclick="openRuleModal()">+ Nueva Regla / Pack REYRE</button>
          </div>
        </div>
        <div class="oc-row-list" id="oc-rules-list"></div>
      </div>
    </div>
  </div>

  <!-- 6. SERVER LOGS (log.lua completo) -->
  <div id="view-logs" style="display:none;">
    <div class="oc">
      <div class="oc-section-card" style="margin-top:0;">
        <div class="oc-section-hdr">
          <div class="oc-section-title"><span>Server &amp; Core Logs</span></div>
          <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
            <select id="ps-log-target" class="oc-select-sm" onchange="loadInlineLogs()"></select>
            <button type="button" class="btn btn-sm" onclick="loadInlineLogs()">↻ Recargar</button>
            <button type="button" class="btn btn-sm" onclick="copyText('ps-logs-box')">Copiar</button>
            <button type="button" class="btn btn-sm btn-toggle-stop" onclick="clearNetworkQuick().then(loadInlineLogs)">Limpiar</button>
          </div>
        </div>
        <pre class="codebox" id="ps-logs-box" style="max-height:480px; margin-bottom:0;"></pre>
      </div>
    </div>
  </div>



</div>

<!-- Modal Crear/Editar -->
<div class="backdrop" id="form-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2 id="form-title">Nuevo Túnel SOCKS5</h2>
      <button class="close-btn" onclick="closeModal('form-modal')">&times;</button>
    </div>
    <form id="tunnel-form" onsubmit="saveTunnel(event)">
      <input type="hidden" id="f-id">
      <input type="hidden" id="f-type" value="ssh">
      <div class="seg-tabs">
        <button type="button" class="seg-tab active" id="tab-ssh" onclick="setTunnelType('ssh')">SSH (-D)</button>
        <button type="button" class="seg-tab" id="tab-xray" onclick="setTunnelType('xray')">Xray (URI / JSON)</button>
      </div>
      <div class="form-grid">
        <div class="full">
          <label>Nombre descriptivo</label>
          <input type="text" id="f-name" placeholder="Ej. Nodo Singapore 1">
        </div>

        <div class="full" id="xray-fields" style="display:none;">
          <div class="seg-tabs" style="margin-bottom:10px;">
            <button type="button" class="seg-tab active" id="xray-mode-uri-btn" onclick="setXrayInputMode('uri')">Enlace URI / JSON</button>
            <button type="button" class="seg-tab" id="xray-mode-manual-btn" onclick="setXrayInputMode('manual')">Formulario Manual</button>
          </div>
          <div id="xray-uri-box">
            <label>Enlace URI o Config JSON (vless://, trojan://, vmess:// o Xray JSON: shadowsocks, socks, http) <span id="uri-hint" style="color:var(--muted)">*</span></label>
            <textarea id="f-uri" rows="5" placeholder="vless://uuid@ip:443?security=tls&sni=...#Nombre&#10;trojan://pass@ip:443?security=tls&sni=...#Nombre&#10;vmess://eyJ2IjoiMiIs...&#10;o pega directamente JSON de Xray (vless, trojan, vmess, shadowsocks, socks, http)" oninput="onUriInput()" style="font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;"></textarea>
            <div class="preset-row">
              <span class="preset" onclick="formatXrayJsonField()">Formatear JSON</span>
              <span class="preset" onclick="insertXrayExample('vless_uri')">Ej. VLESS URI</span>
              <span class="preset" onclick="insertXrayExample('vless_json')">Ej. VLESS JSON</span>
              <span class="preset" onclick="insertXrayExample('trojan_uri')">Ej. Trojan URI</span>
              <span class="preset" onclick="insertXrayExample('vmess_uri')">Ej. VMess URI</span>
              <span class="preset" onclick="insertXrayExample('ss_json')">Ej. Shadowsocks JSON</span>
              <span class="preset" onclick="insertXrayExample('socks_json')">Ej. SOCKS5 JSON</span>
              <span class="preset" onclick="insertXrayExample('http_json')">Ej. HTTP JSON</span>
            </div>
          </div>
          <div id="xray-manual-box" style="display:none;">
            <div class="form-grid">
              <div>
                <label>Protocolo *</label>
                <select id="xm-proto" onchange="updateXrayManualFields()">
                  <option value="vless">VLESS</option>
                  <option value="trojan">Trojan</option>
                  <option value="vmess">VMess</option>
                  <option value="shadowsocks">Shadowsocks</option>
                  <option value="socks">SOCKS5 (upstream)</option>
                  <option value="http">HTTP (upstream)</option>
                </select>
              </div>
              <div>
                <label>Puerto remoto *</label>
                <input type="number" id="xm-port" min="1" max="65535" value="443">
              </div>
              <div class="full">
                <label>Servidor / Host *</label>
                <input type="text" id="xm-host" placeholder="ejemplo.com o IP">
              </div>
              <div id="xm-user-wrap" style="display:none;">
                <label>Usuario (opcional)</label>
                <input type="text" id="xm-user" placeholder="usuario">
              </div>
              <div id="xm-secret-wrap" class="full">
                <label id="xm-secret-label">UUID / Contraseña *</label>
                <input type="text" id="xm-secret" placeholder="UUID (VLESS/VMess) o Password (Trojan/SS)">
              </div>
              <div id="xm-method-wrap" style="display:none;">
                <label>Método / Cifrado</label>
                <input type="text" id="xm-method" value="aes-256-gcm" placeholder="aes-256-gcm, chacha20-poly1305, auto">
              </div>
              <div id="xm-flow-wrap">
                <label>Flow (opcional)</label>
                <select id="xm-flow">
                  <option value="">(ninguno)</option>
                  <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                </select>
              </div>
              <div id="xm-net-wrap">
                <label>Transporte (network)</label>
                <select id="xm-net" onchange="updateXrayManualFields()">
                  <option value="tcp">tcp</option>
                  <option value="ws">ws (WebSocket)</option>
                  <option value="grpc">grpc</option>
                  <option value="httpupgrade">httpupgrade</option>
                  <option value="xhttp">xhttp</option>
                </select>
              </div>
              <div id="xm-sec-wrap">
                <label>Seguridad</label>
                <select id="xm-sec" onchange="updateXrayManualFields()">
                  <option value="none">none</option>
                  <option value="tls" selected>tls</option>
                  <option value="reality">reality</option>
                </select>
              </div>
              <div id="xm-wshost-wrap" style="display:none;">
                <label>Host Header / Authority</label>
                <input type="text" id="xm-wshost" placeholder="cdn.ejemplo.com">
              </div>
              <div id="xm-path-wrap" style="display:none;">
                <label id="xm-path-label">Path / ServiceName</label>
                <input type="text" id="xm-path" value="/" placeholder="/ws">
              </div>
              <div id="xm-sni-wrap">
                <label>SNI (Server Name)</label>
                <input type="text" id="xm-sni" placeholder="cdn.ejemplo.com">
              </div>
              <div id="xm-fp-wrap">
                <label>Fingerprint uTLS</label>
                <select id="xm-fp">
                  <option value="">(por defecto)</option>
                  <option value="chrome">chrome</option>
                  <option value="firefox">firefox</option>
                  <option value="safari">safari</option>
                  <option value="ios">ios</option>
                  <option value="edge">edge</option>
                  <option value="random">random</option>
                </select>
              </div>
              <div id="xm-pbk-wrap" style="display:none;">
                <label>Reality Public Key (pbk) *</label>
                <input type="text" id="xm-pbk" placeholder="Clave pública Reality">
              </div>
              <div id="xm-sid-wrap" style="display:none;">
                <label>Reality Short ID (sid)</label>
                <input type="text" id="xm-sid" placeholder="ej. 01ab">
              </div>
              <div class="full check-row" id="xm-insecure-wrap">
                <input type="checkbox" id="xm-insecure">
                <label for="xm-insecure" style="margin:0; font-weight:500;">Permitir certificado TLS inseguro (autofirmado / pin SHA-256)</label>
              </div>
            </div>
          </div>
        </div>

        <div id="ssh-host-wrap">
          <label>Host SSH *</label>
          <input type="text" id="f-ssh-host" required placeholder="sg1.example.com">
        </div>
        <div id="ssh-port-wrap">
          <label>Puerto SSH *</label>
          <input type="number" id="f-ssh-port" required min="1" max="65535" value="22">
          <div class="preset-row">
            <span class="preset" onclick="document.getElementById('f-ssh-port').value=22">22 (OpenSSH)</span>
            <span class="preset" onclick="document.getElementById('f-ssh-port').value=442">442 (Dropbear)</span>
          </div>
        </div>
        <div id="ssh-user-wrap">
          <label>Usuario SSH *</label>
          <input type="text" id="f-ssh-user" required placeholder="ssh-user">
        </div>
        <div id="ssh-pass-wrap">
          <label>Contraseña SSH <span id="pass-hint" style="color:var(--muted)"></span></label>
          <div class="input-wrap">
            <input type="password" id="f-ssh-pass" placeholder="Contraseña">
            <button type="button" class="input-eye" id="f-ssh-pass-eye" onclick="toggleSshPassVis()" title="Mostrar / ocultar contraseña">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
        </div>

        <div>
          <label>IP Escucha Local *</label>
          <input type="text" id="f-listen-host" required value="127.0.0.1">
        </div>
        <div>
          <label>Puerto SOCKS5 Local *</label>
          <input type="number" id="f-listen-port" required min="1024" max="65535" value="1080">
        </div>
        <div class="full">
          <div class="check-row">
            <input type="checkbox" id="f-auto" checked>
            <label for="f-auto">Reconexión automática si se cae la conexión (watchdog persistente)</label>
          </div>
        </div>
        <div class="full">
          <label>Notas</label>
          <input type="text" id="f-notes" placeholder="Ej. Sin multi-login, región SG">
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('form-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-btn">Guardar Túnel</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Probar cURL -->
<div class="backdrop" id="test-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2>Probar Proxy vía PHP cURL</h2>
      <button class="close-btn" onclick="closeModal('test-modal')">&times;</button>
    </div>
    <input type="hidden" id="test-id">
    <label>URL de destino (HTTPS/HTTP)</label>
    <div style="display:flex; gap:8px;">
      <input type="text" id="test-url" value="https://api.ipify.org?format=json">
      <button class="btn btn-primary" id="run-test-btn" onclick="runTest()">Probar</button>
    </div>
    <div class="preset-row" style="margin-bottom:14px;">
      <span class="preset" onclick="document.getElementById('test-url').value='https://api.ipify.org?format=json'">api.ipify.org</span>
      <span class="preset" onclick="document.getElementById('test-url').value='https://ifconfig.me/all.json'">ifconfig.me</span>
      <span class="preset" onclick="document.getElementById('test-url').value='https://httpbin.org/ip'">httpbin.org</span>
    </div>
    <div id="test-output" style="display:none;">
      <div style="display:flex; gap:10px; margin-bottom:8px; flex-wrap:wrap;" id="test-badges"></div>
      <pre class="codebox" id="test-body"></pre>
    </div>
  </div>
</div>

<!-- Modal Logs -->
<div class="backdrop" id="logs-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2>Logs del Túnel</h2>
      <button class="close-btn" onclick="closeModal('logs-modal')">&times;</button>
    </div>
    <input type="hidden" id="logs-id">
    <div style="display:flex; justify-content:flex-end; margin-bottom:8px;">
      <button class="btn btn-sm" onclick="loadLogs()">↻ Recargar</button>
    </div>
    <pre class="codebox" id="logs-box" style="max-height:380px;"></pre>
  </div>
</div>

<!-- Modal Exportar Código -->
<div class="backdrop" id="export-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2>Integración PHP cURL &amp; Systemd</h2>
      <button class="close-btn" onclick="closeModal('export-modal')">&times;</button>
    </div>
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <label style="margin:0;">Snippet PHP cURL</label>
      <button class="btn btn-sm" onclick="copyText('exp-php')">Copiar PHP</button>
    </div>
    <pre class="codebox" id="exp-php"></pre>

    <div style="display:flex; justify-content:space-between; align-items:center;">
      <label style="margin:0;">Unidad Systemd (opcional para arranque con el SO)</label>
      <button class="btn btn-sm" onclick="copyText('exp-systemd')">Copiar Unit</button>
    </div>
    <pre class="codebox" id="exp-systemd"></pre>
  </div>
</div>

<!-- Modal Cambiar Contraseña -->
<div class="backdrop" id="pass-modal">
  <div class="modal" style="max-width:400px;">
    <div class="modal-hdr">
      <h2>Cambiar contraseña de acceso</h2>
      <button class="close-btn" onclick="closeModal('pass-modal')">&times;</button>
    </div>
    <form id="pass-form" onsubmit="savePanelPassword(event)">
      <div class="form-grid" style="grid-template-columns:1fr;">
        <div>
          <label>Contraseña actual *</label>
          <input type="password" id="p-current" required placeholder="Contraseña actual">
        </div>
        <div>
          <label>Nueva contraseña *</label>
          <input type="password" id="p-new" required placeholder="Nueva contraseña">
        </div>
        <div>
          <label>Confirmar nueva contraseña *</label>
          <input type="password" id="p-confirm" required placeholder="Repite la nueva contraseña">
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('pass-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-pass-btn">Actualizar clave</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Regla OpenClash -->
<div class="backdrop" id="rule-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2 id="rule-modal-title">Nueva Regla de Enrutamiento</h2>
      <button class="close-btn" onclick="closeModal('rule-modal')">&times;</button>
    </div>
    <form id="rule-form" onsubmit="saveRuleForm(event)">
      <input type="hidden" id="r-id">
      <div class="form-grid">
        <div class="full">
          <label>Nombre de la regla</label>
          <input type="text" id="r-name" placeholder="Ej. Streaming / YouTube / Bancos">
        </div>
        <div>
          <label>Tipo de coincidencia *</label>
          <select id="r-match-type">
            <option value="domain">Dominio + subdominios</option>
            <option value="full">Dominio exacto</option>
            <option value="keyword">Palabra clave en dominio</option>
            <option value="ip">IP o CIDR</option>
            <option value="clash">Clash Ruleset (DOMAIN-SUFFIX / KEYWORD / IP-CIDR / DST-PORT)</option>
          </select>
        </div>
        <div>
          <label>Servidor o grupo destino *</label>
          <select id="r-target"></select>
        </div>
        <div class="full">
          <label>Sitios / dominios / IPs / reglas Clash (coma o salto de línea) *</label>
          <textarea id="r-patterns" rows="4" required placeholder="youtube.com, youtu.be&#10;o formato Clash:&#10;DOMAIN-SUFFIX,googlevideo.com"></textarea>
          <div class="preset-row" id="r-provider-presets">
            <span class="preset" onclick="addRulePreset('youtube.com, youtu.be, googlevideo.com', 'YouTube')">+ YouTube rápido</span>
            <span class="preset" onclick="addRulePreset('api.ipify.org, ifconfig.me, ipinfo.io', 'Test IP')">+ Test IP</span>
          </div>
          <div id="r-reyre-packs" style="margin-top:8px; display:none;">
            <div style="font-size:0.72rem; color:var(--muted); margin-bottom:5px;">Importar Rule Provider oficial REYRE Mod v0.47.110 (1 clic):</div>
            <div class="preset-row" id="r-reyre-packs-list"></div>
          </div>
        </div>
        <div class="full">
          <div class="check-row">
            <input type="checkbox" id="r-enabled" checked>
            <label for="r-enabled">Activar regla inmediatamente (Switch ON)</label>
          </div>
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('rule-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-rule-btn">Guardar Regla</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Puertos Router OpenClash -->
<div class="backdrop" id="router-ports-modal">
  <div class="modal" style="max-width:420px;">
    <div class="modal-hdr">
      <h2>Puertos del Gateway OpenClash</h2>
      <button class="close-btn" onclick="closeModal('router-ports-modal')">&times;</button>
    </div>
    <form id="router-ports-form" onsubmit="saveRouterPorts(event)">
      <div class="form-grid">
        <div class="full">
          <label>IP de escucha *</label>
          <input type="text" id="rp-host" required value="127.0.0.1">
        </div>
        <div>
          <label>Puerto SOCKS5 *</label>
          <input type="number" id="rp-socks" required min="1024" max="65535" value="1070">
        </div>
        <div>
          <label>Puerto HTTP (0 = desactivar)</label>
          <input type="number" id="rp-http" required min="0" max="65535" value="7890">
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('router-ports-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-rp-btn">Guardar Puertos</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Detalle Conexión Network -->
<div class="backdrop" id="net-detail-modal">
  <div class="modal" style="max-width:520px;">
    <div class="modal-hdr">
      <h2>Detalle de Conexión</h2>
      <button class="close-btn" onclick="closeModal('net-detail-modal')">&times;</button>
    </div>
    <div id="net-detail-body" class="detail-list"></div>
    <div class="modal-ftr" id="net-detail-ftr"></div>
  </div>
</div>

<!-- Modal Crear/Editar Grupo de Servidores -->
<div class="backdrop" id="group-modal">
  <div class="modal" style="max-width:500px;">
    <div class="modal-hdr">
      <h2 id="group-modal-title">Nuevo Grupo de Servidores</h2>
      <button class="close-btn" onclick="closeModal('group-modal')">&times;</button>
    </div>
    <form id="group-form" onsubmit="saveGroupForm(event)">
      <input type="hidden" id="g-id" value="">
      <div class="form-grid">
        <div class="field full">
          <label for="g-name">Nombre del grupo</label>
          <input id="g-name" placeholder="Auto-Failover US" required>
        </div>
        <div class="field">
          <label for="g-type">Estrategia</label>
          <select id="g-type">
            <option value="failover">Failover (menor latencia)</option>
            <option value="load_balance">Load Balance (Round-Robin)</option>
          </select>
        </div>
        <div class="field">
          <label for="g-fallback">Si todos los servers caen</label>
          <select id="g-fallback">
            <option value="direct">Salir Directo</option>
            <option value="block">Bloquear tráfico</option>
          </select>
        </div>
        <div class="field full">
          <label>Servidores miembros</label>
          <div class="chk-list" id="g-members-list"></div>
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('group-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-group-btn">Guardar Grupo</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Guardar Perfil -->
<div class="backdrop" id="profile-modal">
  <div class="modal" style="max-width:420px;">
    <div class="modal-hdr">
      <h2>Guardar Perfil Actual</h2>
      <button class="close-btn" onclick="closeModal('profile-modal')">&times;</button>
    </div>
    <form onsubmit="saveProfileForm(event)">
      <div class="form-grid" style="grid-template-columns:1fr;">
        <div class="field">
          <label for="prof-name">Nombre del perfil (ej. mi-reyre, trabajo, streaming)</label>
          <input id="prof-name" required placeholder="mi-perfil">
        </div>
      </div>
      <div class="modal-ftr">
        <button type="button" class="btn" onclick="closeModal('profile-modal')">Cancelar</button>
        <button type="submit" class="btn btn-primary" id="save-prof-btn">Guardar Perfil</button>
      </div>
    </form>
  </div>
</div>

<!-- Modal Editor YAML OpenClash (Servers + Reglas) -->
<div class="backdrop" id="yaml-editor-modal">
  <div class="modal" style="max-width:860px;">
    <div class="modal-hdr">
      <h2 id="yaml-editor-title">Editor YAML OpenClash (Servers y Reglas)</h2>
      <button class="close-btn" onclick="closeModal('yaml-editor-modal')">&times;</button>
    </div>
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; gap:8px; flex-wrap:wrap;">
      <div class="seg-tabs" style="margin-bottom:0;">
        <button type="button" class="seg-tab active" id="yaml-tab-full" onclick="openYamlEditorModal('full')">Todo (YAML)</button>
        <button type="button" class="seg-tab" id="yaml-tab-servers" onclick="openYamlEditorModal('servers')">Servers (proxies)</button>
        <button type="button" class="seg-tab" id="yaml-tab-rules" onclick="openYamlEditorModal('rules')">Reglas &amp; Grupos</button>
      </div>
      <div style="display:flex; gap:6px; flex-wrap:wrap;">
        <button type="button" class="btn btn-sm" onclick="copyYamlEditor()">Copiar YAML</button>
        <button type="button" class="btn btn-sm" onclick="downloadYamlEditor()">Descargar .yaml</button>
        <button type="button" class="btn btn-sm" onclick="openRawConfigModal()">Ver Xray JSON / PAC</button>
      </div>
    </div>
    <textarea id="yaml-editor-box" rows="20" spellcheck="false" style="font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; line-height:1.45; white-space:pre; overflow-wrap:normal; overflow-x:auto;"></textarea>
    <div id="yaml-editor-err" style="display:none; margin-top:8px; padding:8px 10px; border-radius:6px; background:rgba(220,38,38,.08); border:1px solid rgba(220,38,38,.35); color:var(--red); font-size:12px;"></div>
    <div class="modal-ftr">
      <button type="button" class="btn" onclick="closeModal('yaml-editor-modal')">Cancelar</button>
      <button type="button" class="btn btn-primary" id="save-yaml-btn" onclick="saveYamlEditor()">Guardar y Aplicar YAML</button>
    </div>
  </div>
</div>

<!-- Modal Config Raw Xray/Router -->
<div class="backdrop" id="raw-config-modal">
  <div class="modal" style="max-width:740px;">
    <div class="modal-hdr">
      <h2>Configuración Interna (Xray Core JSON / PAC)</h2>
      <button class="close-btn" onclick="closeModal('raw-config-modal')">&times;</button>
    </div>
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; gap:8px; flex-wrap:wrap;">
      <div style="display:flex; gap:6px;">
        <button type="button" class="btn btn-sm" onclick="loadRawConfigTab('xray')">Xray Core JSON</button>
        <button type="button" class="btn btn-sm" onclick="loadRawConfigTab('router')">Perfil JSON</button>
        <button type="button" class="btn btn-sm" onclick="loadRawConfigTab('pac')">Script PAC</button>
      </div>
      <button type="button" class="btn btn-sm" onclick="copyText('raw-config-box')">Copiar</button>
    </div>
    <pre class="codebox" id="raw-config-box" style="max-height:420px;"></pre>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let tunnelsCache = [];
let routerCache = null;
let pingCache = {};
let ruleProvidersCache = [];
let myIpCache = null;
let rawConfigCache = null;
let geoStatusCache = null;
let activePluginTab = 'op';
let networkCache = {events: [], total: 0, by_server: [], by_rule: {}};
let filteredNetworkCache = [];
let networkPaused = false;
let currentView = localStorage.getItem('socks_mgr_view') || 'openclash';
let yamlEditorScope = 'full';
let ocTheme = localStorage.getItem('oc-theme') || 'light';

function applyOcTheme() {
  const root = document.getElementById('oc-root');
  const isDark = ocTheme === 'dark';
  if (root) {
    if (isDark) root.setAttribute('data-darkmode', 'true');
    else root.removeAttribute('data-darkmode');
  }
  document.body.classList.toggle('oc-dark', isDark);
}

function toggleOcTheme() {
  ocTheme = ocTheme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('oc-theme', ocTheme);
  applyOcTheme();
  if (routerCache) renderOpenClash(routerCache);
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove('show'), 3200);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

async function api(path, opts = {}) {
  const res = await fetch('?api=' + path, opts);
  const data = await res.json();
  if (res.status === 401 || data.auth_required) {
    location.reload();
    throw new Error(data.error || 'Sesión expirada');
  }
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Error en la petición');
  }
  return data;
}

async function refreshList() {
  try {
    const data = await api('list');
    tunnelsCache = data.tunnels;
    routerCache = data.router || null;
    pingCache = data.ping_cache || {};
    ruleProvidersCache = data.rule_providers || [];
    geoStatusCache = data.geo_status || null;
    renderTunnels(data.tunnels);
    if (routerCache) {
      renderOpenClash(routerCache);
    }

  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function switchView(view) {
  const validViews = ['openclash', 'settings', 'overwrite', 'subscribe', 'config', 'servers', 'logs'];
  currentView = validViews.includes(view) ? view : 'openclash';
  localStorage.setItem('socks_mgr_view', currentView);
  ['openclash', 'settings', 'overwrite', 'subscribe', 'config', 'servers', 'logs'].forEach(v => {
    const t = document.getElementById('vtab-' + v);
    const b = document.getElementById('view-' + v);
    if (t) t.classList.toggle('active', currentView === v);
    if (b) b.style.display = currentView === v ? 'block' : 'none';
  });
  applyOcTheme();
  if (['settings', 'overwrite', 'subscribe', 'config', 'logs'].includes(currentView) && routerCache) {
    populatePluginSettings(routerCache);
    if (currentView === 'logs') loadInlineLogs();
  }
}

function targetInfo(target) {
  if (target === 'direct') return {label: 'Directo (sin proxy)', cls: 'direct', active: true};
  if (target === 'block')  return {label: 'Bloquear tráfico', cls: 'block', active: true};
  const groups = (routerCache && routerCache.groups) || [];
  const g = groups.find(x => x.id === target);
  if (g) {
    const members = g.members || [];
    const upCount = members.filter(id => {
      const t = tunnelsCache.find(x => x.id === id);
      return t && t.runtime && t.runtime.status === 'running';
    }).length;
    const prefix = g.type === 'load_balance' ? 'LB: ' : 'FO: ';
    return {
      label: `${prefix}${g.name} (${upCount}/${members.length})`,
      cls: upCount > 0 ? 'group' : 'warn',
      active: upCount > 0,
    };
  }
  const t = tunnelsCache.find(x => x.id === target);
  if (!t) return {label: 'Server eliminado', cls: 'warn', active: false};
  const isUp = t.runtime && t.runtime.status === 'running';
  return {
    label: t.name + (isUp ? '' : ' (detenido)'),
    cls: isUp ? '' : 'warn',
    active: isUp,
  };
}

function buildTargetOptionsHtml(selectedValue) {
  const opts = [
    `<option value="direct"${selectedValue === 'direct' ? ' selected' : ''}>Directo (sin proxy)</option>`,
    `<option value="block"${selectedValue === 'block' ? ' selected' : ''}>Bloquear tráfico</option>`,
  ];
  const groups = (routerCache && routerCache.groups) || [];
  if (groups.length) {
    opts.push('<optgroup label="Grupos (Failover / Balanceo)">');
    for (const g of groups) {
      const sel = selectedValue === g.id ? ' selected' : '';
      const tag = g.type === 'load_balance' ? 'LB' : 'Failover';
      opts.push(`<option value="${esc(g.id)}"${sel}>◈ [${tag}] ${esc(g.name)} (${(g.members || []).length})</option>`);
    }
    opts.push('</optgroup>');
  }
  if (tunnelsCache.length) {
    opts.push('<optgroup label="Servidores">');
    for (const t of tunnelsCache) {
      const st = t.runtime && t.runtime.status === 'running' ? '●' : '○';
      const sel = selectedValue === t.id ? ' selected' : '';
      opts.push(`<option value="${esc(t.id)}"${sel}>${st} ${esc(t.name)} (:${t.listen_port})</option>`);
    }
    opts.push('</optgroup>');
  }
  return opts.join('');
}

function formatBytes(b) {
  b = Number(b || 0);
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}

function formatPingBadge(tunnelId) {
  const p = pingCache && pingCache[tunnelId];
  if (!p) return '';
  if (!p.ok || p.latency_ms == null) return `<span class="ping-badge bad">timeout</span>`;
  const cls = p.latency_ms <= 180 ? '' : (p.latency_ms <= 450 ? 'med' : 'bad');
  return `<span class="ping-badge ${cls}">${p.latency_ms} ms</span>`;
}

function renderOpenClash(r) {
  const rt = r.runtime || {};
  const ds = r.desktop_sync || {};
  const st = rt.status || 'stopped';
  const dotCls = st === 'running' ? 'dot-running' : (st === 'connecting' ? 'dot-connecting' : 'dot-stopped');
  const stText = st === 'running' ? 'Running' : (st === 'connecting' ? 'Starting' : 'Stopped');
  const stColor = st === 'running' ? '#059669' : (st === 'connecting' ? '#d97706' : '#64748b');
  const isBusy = st !== 'stopped';
  const socksUri = `socks5://${r.listen_host}:${r.socks_port}`;
  const httpPort = parseInt(r.http_port || 0, 10);
  const httpUri = httpPort > 0 ? `http://${r.listen_host}:${httpPort}` : '';
  const autoSys = r.auto_system_proxy !== false;
  const proxyMode = r.proxy_mode || 'rule';
  const snifferOn = r.sniffer !== false;
  const disableQuic = !!r.disable_quic;
  const activeProfile = r.active_profile || 'default';
  const profiles = r.profiles || [{name: activeProfile, active: true}];
  const activeRulesCount = (r.rules || []).filter(x => x.enabled).length;
  const totalRulesCount = (r.rules || []).length;
  const pctRules = totalRulesCount ? Math.round((activeRulesCount / totalRulesCount) * 100) : 100;
  const modDate = (r.updated_at || '').replace('T', ' ').slice(0, 19) || '--';

  const tabDot = document.getElementById('oc-tab-dot');
  tabDot.className = 'dot ' + dotCls;
  const miniPill = document.getElementById('oc-mini-pill');
  const miniChip = document.getElementById('oc-mini-chip');
  if (st === 'running') {
    miniPill.style.display = 'inline-flex';
    miniChip.textContent = socksUri;
    miniChip.dataset.uri = socksUri;
  } else {
    miniPill.style.display = 'none';
  }

  const profOpts = profiles.map(p => {
    const sel = p.name === activeProfile ? ' selected' : '';
    return `<option value="${esc(p.name)}"${sel}>${esc(p.name)} (${p.rules_count ?? 0} reglas)</option>`;
  }).join('');

  const announceMsg = `OpenClash Mod v${rt.oc_version || '0.47.110-PC'} · Core ${rt.xray_version || 'Xray'} · Perfil activo: ${activeProfile} (${activeRulesCount}/${totalRulesCount} reglas) · ${ds.alive && ds.mode === 'manual' ? 'Sistema PC sincronizado (' + (ds.socks || socksUri) + ')' : 'Modo local en esta PC'}`;
  const gwWrap = document.getElementById('oc-gateway-card');
  if (!document.getElementById('oc-left-card') || !document.getElementById('oc-right-card')) {
    gwWrap.innerHTML = `
      <div class="main-cards-container">
        <div class="announcement-card">
          <div id="oc-announce-banner" class="announcement-banner" onmouseenter="document.getElementById('oc-announce-content')?.classList.add('paused')" onmouseleave="document.getElementById('oc-announce-content')?.classList.remove('paused')">
            <div class="megaphone-container">
              <svg id="megaphone" xmlns="http://www.w3.org/2000/svg" width="15" height="15" fill="currentColor" viewBox="0 0 256 256">
                <path d="M228.54,86.66l-176.06-54A16,16,0,0,0,32,48V192a16,16,0,0,0,16,16,16,16,0,0,0,4.52-.65L136,181.73V192a16,16,0,0,0,16,16h32a16,16,0,0,0,16-16v-29.9l28.54-8.75A16.09,16.09,0,0,0,240,138V102A16.09,16.09,0,0,0,228.54,86.66ZM136,165,48,192V48l88,27Zm48,27H152V176.82L184,167Zm40-54-.11,0L152,160.08V79.92l71.89,22,.11,0v36Z"></path>
              </svg>
            </div>
            <div id="oc-announce-content" class="announcement-content"></div>
          </div>
        </div>
        <div id="oc-left-card" class="main-card"></div>
        <div id="oc-right-card" class="main-card"></div>
      </div>
    `;
  }
  const annBanner = document.getElementById('oc-announce-banner');
  const annEl = document.getElementById('oc-announce-content');
  if (annBanner && annEl) {
    const visibleW = annBanner.clientWidth;
    if (annEl.dataset.msg !== announceMsg || (visibleW > 0 && !annEl.dataset.measured)) {
      annEl.dataset.msg = announceMsg;
      annEl.textContent = announceMsg;
      annEl.classList.remove('scrolling');
      void annEl.offsetWidth;
      const vpW = visibleW || 700;
      const txtW = annEl.scrollWidth || 500;
      if (visibleW > 0 && annEl.scrollWidth > 0) annEl.dataset.measured = '1';
      const dist = -(txtW + vpW);
      const durSec = Math.max(12, Math.min(36, Math.round((txtW + vpW) / 70)));
      annBanner.style.setProperty('--scroll-distance', dist + 'px');
      annEl.style.animationDuration = durSec + 's';
      annEl.style.animationIterationCount = 'infinite';
      annEl.classList.add('scrolling');
    }
  }

  if (!(document.activeElement && document.activeElement.id === 'oc-profile-select')) {
  document.getElementById('oc-left-card').innerHTML = `
        <!-- Row 1: Running Status -->
        <div class="card-row full-width core-status-row">
          <div class="sub-card">
            <div class="card-title">Running Status</div>
            <div class="version-display-container">
              <div class="version-display" title="OpenClash Mod Version">
                <span class="version-text">v${esc((rt.oc_version || '0.47.110-PC').replace('-PC',''))}</span>
              </div>
              <div class="version-display" title="Core Xray">
                <span class="version-text">${esc(rt.xray_version || 'Xray')}</span>
              </div>
            </div>
            <div class="core-main-controls">
              <div class="core-status-toggle">
                <span class="value-indicator"><b style="color:${stColor};">${esc(stText)}${rt.uptime ? ' · ' + esc(rt.uptime) : ''}</b></span>
                <div class="plugin-toggle-container">
                  <label class="plugin-toggle-switch" title="${isBusy ? 'Detener Gateway' : 'Iniciar Gateway'}">
                    <input type="checkbox" ${isBusy ? 'checked' : ''} onchange="doRouterAction(this.checked ? 'start' : 'stop')">
                    <span class="plugin-toggle-slider"></span>
                  </label>
                </div>
              </div>
              <div class="core-control-buttons">
                <button type="button" class="icon-btn action-btn" title="Restart Core" onclick="doRouterAction('restart')">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 4v6h-6"></path><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg>
                </button>
                <button type="button" class="icon-btn action-btn" id="edit_overwrite" title="Cargar plantilla REYRE-K" onclick="applyReyreTemplate('reyre-k')">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" fill="currentColor" viewBox="0 0 256 256">
                    <path d="M12,111l112,64a8,8,0,0,0,7.94,0l112-64a8,8,0,0,0,0-13.9l-112-64a8,8,0,0,0-7.94,0l-112,64A8,8,0,0,0,12,111ZM128,49.21,223.87,104,128,158.79,32.13,104ZM246.94,140A8,8,0,0,1,244,151L132,215a8,8,0,0,1-7.94,0L12,151A8,8,0,0,1,20,137.05l108,61.74,108-61.74A8,8,0,0,1,246.94,140Z"></path>
                  </svg>
                  <span class="btn-text">REYRE Mod</span>
                </button>
              </div>
            </div>
            <div class="card-actions">
              <button type="button" class="icon-btn theme-toggle-btn" title="Cambiar tema Light/Dark" onclick="toggleOcTheme()">
                ${ocTheme === 'dark'
                  ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>`
                  : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>`
                }
              </button>
              <button type="button" class="icon-btn action-btn" title="Configurar puertos" onclick="openRouterPortsModal()">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"></path><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"></path></svg>
              </button>
              <button type="button" class="icon-btn action-btn" title="Ver JSON Xray / PAC" onclick="openRawConfigModal()">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"></path><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"></path></svg>
              </button>
              <button type="button" class="icon-btn action-btn" title="Ver Logs" onclick="openLogsModal('__router__')">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="8" y1="6" x2="21" y2="6"></line><line x1="8" y1="12" x2="21" y2="12"></line><line x1="8" y1="18" x2="21" y2="18"></line><line x1="3" y1="6" x2="3.01" y2="6"></line><line x1="3" y1="12" x2="3.01" y2="12"></line><line x1="3" y1="18" x2="3.01" y2="18"></line></svg>
              </button>
              <button type="button" class="icon-btn action-btn" id="logo_btn" title="Powered by Xray PC" onclick="openRawConfigModal()">
                <img src="assets/openclash/img/logo.png" width="14" height="14" alt="Core"/>
                <span class="logo-text">Powered by <span class="mihomo-link">Xray · PC</span></span>
              </button>
            </div>
          </div>
        </div>

        <!-- Row 2: Running Mode (PC) & Proxy Mode -->
        <div class="card-row dual-cards mode-row">
          <div class="sub-card">
            <div class="card-title">Running Mode (PC)</div>
            <div class="card-content">
              <div class="card-value"><span class="value-indicator"><b>${autoSys ? 'Auto Sync' : 'Solo Local'}</b></span></div>
              <div class="card-controls">
                <div class="cbi-button-group" style="display: inline-flex;">
                  <input type="radio" id="oc_sys_auto" name="oc_sys_mode" ${autoSys ? 'checked' : ''} onclick="saveAutoSystemProxy(true)"><label for="oc_sys_auto" class="cbi-button-option">Auto PC</label>
                  <input type="radio" id="oc_sys_local" name="oc_sys_mode" ${!autoSys ? 'checked' : ''} onclick="saveAutoSystemProxy(false)"><label for="oc_sys_local" class="cbi-button-option">Local</label>
                </div>
              </div>
            </div>
          </div>
          <div class="sub-card">
            <div class="card-title">Proxy Mode</div>
            <div class="card-content">
              <div class="card-controls">
                <div class="cbi-button-group" style="display: inline-flex;">
                  <input type="radio" id="oc_pm_rule" name="oc_pm" ${proxyMode === 'rule' ? 'checked' : ''} onclick="setProxyMode('rule')"><label for="oc_pm_rule" class="cbi-button-option">Rule</label>
                  <input type="radio" id="oc_pm_global" name="oc_pm" ${proxyMode === 'global' ? 'checked' : ''} onclick="setProxyMode('global')"><label for="oc_pm_global" class="cbi-button-option">Global</label>
                  <input type="radio" id="oc_pm_direct" name="oc_pm" ${proxyMode === 'direct' ? 'checked' : ''} onclick="setProxyMode('direct')"><label for="oc_pm_direct" class="cbi-button-option">Direct</label>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Row 3: Sniffer & Disable QUIC -->
        <div class="card-row stats-grid">
          <div class="sub-card">
            <div class="card-title">Sniffer (TLS/HTTP/QUIC)</div>
            <div class="card-content">
              <div class="card-controls">
                <div class="cbi-button-group" style="display: inline-flex;">
                  <input type="radio" id="oc_snf_on" name="oc_snf" ${snifferOn ? 'checked' : ''} onclick="saveSniffer(true)"><label for="oc_snf_on" class="cbi-button-option">On</label>
                  <input type="radio" id="oc_snf_off" name="oc_snf" ${!snifferOn ? 'checked' : ''} onclick="saveSniffer(false)"><label for="oc_snf_off" class="cbi-button-option">Off</label>
                </div>
              </div>
            </div>
          </div>
          <div class="sub-card">
            <div class="card-title">Disable QUIC (UDP:443)</div>
            <div class="card-content">
              <div class="card-controls">
                <div class="cbi-button-group" style="display: inline-flex;">
                  <input type="radio" id="oc_quic_on" name="oc_quic" ${disableQuic ? 'checked' : ''} onclick="saveDisableQuic(true)"><label for="oc_quic_on" class="cbi-button-option">On</label>
                  <input type="radio" id="oc_quic_off" name="oc_quic" ${!disableQuic ? 'checked' : ''} onclick="saveDisableQuic(false)"><label for="oc_quic_off" class="cbi-button-option">Off</label>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Row 4: Config File -->
        <div class="card-row full-width">
          <div class="sub-card">
            <div class="card-title">Config File</div>
            <div class="config-file-content">
              <div class="subscription-info-container">
                <div class="subscription-nav-arrow left" onclick="cycleProfile(-1)" title="Previous"></div>
                <div class="subscription-nav-arrow right" onclick="cycleProfile(1)" title="Next"></div>
                <div class="subscription-info-main">
                  <div class="subscription-info-header">
                    <div class="config-file-name-wrapper">
                      <div class="config-file-name"><span class="selected-file-dot"></span>${esc(activeProfile)}.yaml</div>
                    </div>
                    <div class="file-info">
                      <span class="file-info-item">Updated: ${esc(modDate)}</span>
                    </div>
                  </div>
                  <div class="subscription-info-details">
                    <div class="subscription-progress">
                      <div class="subscription-progress-bar">
                        <div class="subscription-progress-fill ${pctRules >= 50 ? 'high' : 'medium'}" style="width: ${pctRules}%"></div>
                      </div>
                      <div class="subscription-info-text">
                        ${activeRulesCount}/${totalRulesCount} reglas activas · ${(r.groups || []).length} grupos · Modo ${esc(proxyMode.toUpperCase())}
                      </div>
                    </div>
                    <div class="card-actions subscription-actions-row">
                      <div class="subscription-overwrite-tags">
                        <span class="subscription-overwrite-tag type-file" style="cursor:pointer;" onclick="applyReyreTemplate('reyre-k')">reyre-k.yaml</span>
                        <span class="subscription-overwrite-tag type-http" style="cursor:pointer;" onclick="applyReyreTemplate('reyre-s')">reyre-s.yaml</span>
                        <span class="subscription-overwrite-tag" style="cursor:pointer;" onclick="openYamlEditorModal('full')">Editar YAML</span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              <div class="config-file-bottom">
                <div class="config-selector">
                  <select id="oc-profile-select" class="config-select">${profOpts}</select>
                </div>
                <div class="card-actions">
                  <button type="button" class="icon-btn action-btn" title="SwiTch perfil" onclick="switchProfileSelected()">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 1 21 5 17 9"></polyline><path d="M3 11V9a4 4 0 0 1 4-4h14"></path><polyline points="7 23 3 19 7 15"></polyline><path d="M21 13v2a4 4 0 0 1-4 4H3"></path></svg>
                  </button>
                  <button type="button" class="icon-btn action-btn" title="Editar YAML (Servers y Reglas)" onclick="openYamlEditorModal('full')">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
                  </button>
                  <button type="button" class="icon-btn action-btn" title="Guardar perfil actual" onclick="openProfileModal()">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"></line><line x1="5" y1="12" x2="19" y2="12"></line></svg>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
  `;
  document.getElementById('oc-right-card').innerHTML = `
        <!-- Row 1: Control Panel & Mix Proxy (status.htm exacto) -->
        <div class="card-row dual-cards">
          <div class="sub-card">
            <div class="card-title">Control Panel</div>
            <div class="card-content">
              <div class="card-value">
                <span class="value-indicator" style="width:100%;"><b style="color:var(--success-color);">${esc(r.listen_host)}:${r.cn_port || 9090}</b></span>
              </div>
            </div>
            <div class="card-actions">
              <button type="button" class="icon-btn copy-btn" title="Copy Address" onclick="copyControlPanelUrl()">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
              </button>
              <button type="button" class="icon-btn copy-btn" title="Copy Secret" onclick="copyRaw('${esc(r.dashboard_secret || '')}', '${r.dashboard_secret ? 'Secret copiado' : 'No control panel secret set'}')">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><circle cx="12" cy="16" r="1"></circle><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
              </button>
            </div>
          </div>
          <div class="sub-card">
            <div class="card-title">Mix Proxy</div>
            <div class="card-content">
              <div class="card-value">
                <span class="value-indicator" style="width:100%;"><b style="color:var(--success-color);">${esc(r.listen_host)}:${httpPort > 0 ? httpPort : r.socks_port}</b></span>
              </div>
            </div>
            <div class="card-actions">
              <button type="button" class="icon-btn copy-btn" title="Copy Address" onclick="copyRaw('${esc(httpUri || socksUri)}')">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
              </button>
              <button type="button" class="icon-btn action-btn" title="Get PAC Config" onclick="downloadPacConfig()">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path><path d="M2 12h20"></path></svg>
              </button>
              <button type="button" class="icon-btn copy-btn" title="Copy Auth Info" onclick="copyRaw('${esc((r.proxy_auth_user || '') + ':' + (r.proxy_auth_pass || ''))}', '${r.proxy_auth_user ? 'Proxy auth info copiada' : 'No proxy auth info set'}')">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><circle cx="12" cy="16" r="1"></circle><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
              </button>
            </div>
          </div>
        </div>

        <!-- Row 2: Control Panel (4 Dashboards oficiales OpenClash) -->
        <div class="card-row full-width">
          <div class="sub-card dashboard-container">
            <div class="card-title">Control Panel</div>
            <div class="dashboard-buttons">
              <button type="button" class="dashboard-btn" onclick="openExternalDashboard('yacd')">Yacd</button>
              <button type="button" class="dashboard-btn" onclick="openExternalDashboard('metacubexd')">Metacubexd</button>
              <button type="button" class="dashboard-btn" onclick="openExternalDashboard('zashboard')">Zashboard</button>
              <button type="button" class="dashboard-btn" onclick="openExternalDashboard('dashboard')">Dashboard</button>
            </div>
          </div>
        </div>

        <!-- Row 3: Quick Actions (4 acciones oficiales OpenClash) -->
        <div class="card-row full-width">
          <div class="sub-card quick-actions-container">
            <div class="card-title">Quick Action</div>
            <div class="quick-actions-buttons">
              <button type="button" class="dashboard-btn" onclick="closeAllConnections()">Close Connect</button>
              <button type="button" class="dashboard-btn" onclick="doRouterAction('restart')">Reload Firewall</button>
              <button type="button" class="dashboard-btn" onclick="flushDnsCache()">Flush DNS</button>
              <button type="button" class="dashboard-btn" onclick="updateGeoNow()">Check Update</button>
            </div>
          </div>
        </div>

        <!-- Row 4: Statistics (exacta 2x4 como oc.css) -->
        <div class="card-row stats-grid">
          <div class="sub-card stat-item"><span class="stat-label">Up</span><span class="stat-value">${formatBytes(rt.up_bps || 0)}/S</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Down</span><span class="stat-value">${formatBytes(rt.down_bps || 0)}/S</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Up Total</span><span class="stat-value">${formatBytes(rt.up_total || 0)}</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Down Total</span><span class="stat-value">${formatBytes(rt.down_total || 0)}</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Connect</span><span class="stat-value">${rt.active_conns ?? 0}</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Ram</span><span class="stat-value">${rt.ram_mb != null ? rt.ram_mb + ' MB' : '0 MB'}</span></div>
          <div class="sub-card stat-item"><span class="stat-label">CPU</span><span class="stat-value">${rt.cpu_pct != null ? rt.cpu_pct + ' %' : '0 %'}</span></div>
          <div class="sub-card stat-item"><span class="stat-label">Load Avg</span><span class="stat-value">${esc(rt.load_avg ?? '0')}</span></div>
        </div>
  `;
  }

  const myIpBox = document.getElementById('oc-myip-box');
  if (myIpBox) {
    myIpBox.innerHTML = myIpCache && myIpCache.ip
      ? `<div class="myip-ip-item" style="min-height:66px; padding:8px;">
           <div class="ip-title">IP Pública Gateway</div>
           <div class="myip-ip-result" style="min-height:auto;">
             <span class="ip-result">${esc(myIpCache.ip)}</span>
             <span class="ip-geo">${esc(myIpCache.country || '')}${myIpCache.isp ? ' · ' + esc(myIpCache.isp) : ''}${myIpCache.latency_ms ? ' (' + myIpCache.latency_ms + ' ms)' : ''}</span>
           </div>
         </div>`
      : `<div class="myip-ip-item" style="min-height:66px; padding:8px;">
           <div class="ip-title">Estado IP</div>
           <div class="myip-ip-result" style="min-height:auto;">
             <span class="ip-geo">Pulsa <b>Consultar IP</b> para verificar tu IP pública actual saliendo por esta PC.</span>
           </div>
         </div>`;
  }

  const gSel = document.getElementById('oc-global-select');
  if (document.activeElement !== gSel) {
    gSel.innerHTML = buildTargetOptionsHtml(r.global_target || 'direct');
  }

  const groupsWrap = document.getElementById('oc-groups-list');
  const groups = r.groups || [];
  if (!groups.length) {
    groupsWrap.innerHTML = `<div class="oc-empty">Sin grupos configurados. Crea un grupo <b>Failover</b> / <b>Load Balance</b> o pulsa <b>REYRE-K</b> en Quick Action.</div>`;
  } else {
    groupsWrap.innerHTML = groups.map(grp => {
      const ti = targetInfo(grp.id);
      const typeLabel = grp.type === 'load_balance' ? 'LOAD BALANCE (Round-Robin)' : 'FAILOVER (Menor latencia)';
      const fbLabel = grp.fallback === 'block' ? 'Fallback: Bloquear' : 'Fallback: Directo';
      const memChips = (grp.members || []).map(id => {
        const t = tunnelsCache.find(x => x.id === id);
        if (!t) return `<span class="oc-chip">? ${esc(id)}</span>`;
        const up = t.runtime && t.runtime.status === 'running';
        return `<span class="oc-chip">${up ? '●' : '○'} ${esc(t.name)} (:${t.listen_port})${formatPingBadge(t.id)}</span>`;
      }).join('');
      return `
        <div class="oc-row-item">
          <div style="min-width:0; flex:1;">
            <div style="display:flex; align-items:center; gap:7px; flex-wrap:wrap; font-size:13px; font-weight:700; color:var(--text-primary);">
              <span>${esc(grp.name)}</span>
              <span class="oc-badge">${esc(typeLabel)}</span>
              <span class="oc-badge ${ti.active ? 'ok' : 'warn'}">◈ ${esc(ti.label)}</span>
              <span class="oc-badge">${esc(fbLabel)}</span>
            </div>
            <div class="oc-chip-row">${memChips}</div>
          </div>
          <div style="display:flex; gap:6px; align-items:center;">
            <button type="button" class="icon-btn" onclick="openGroupModal('${esc(grp.id)}')" title="Editar grupo">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
            </button>
            <button type="button" class="icon-btn" onclick="deleteGroup('${esc(grp.id)}')" title="Eliminar grupo" style="color:var(--error-color);">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>
            </button>
          </div>
        </div>
      `;
    }).join('');
  }

  const rulesWrap = document.getElementById('oc-rules-list');
  if (document.activeElement && document.activeElement.classList && document.activeElement.classList.contains('oc-inline-select')) {
    return;
  }
  const rules = r.rules || [];
  if (!rules.length) {
    rulesWrap.innerHTML = `<div class="oc-empty">Sin reglas específicas todavía. Pulsa <b>REYRE-K</b> en Quick Action o <b>+ Nueva Regla / Pack REYRE</b>.</div>`;
    return;
  }

  const mtLabels = {domain: 'DOMINIO', full: 'EXACTO', keyword: 'KEYWORD', ip: 'IP/CIDR', clash: 'CLASH RULE-SET'};
  let shownInactiveSep = false;
  rulesWrap.innerHTML = rules.map((rule, idx) => {
    const ti = targetInfo(rule.target);
    const mt = mtLabels[rule.match_type] || 'DOMINIO';
    const allPats = rule.patterns || [];
    const maxPreview = 6;
    const pats = allPats.slice(0, maxPreview).map(p => `<span class="oc-chip">${esc(p)}</span>`).join('')
      + (allPats.length > maxPreview ? `<span class="oc-chip" style="color:var(--primary-color); font-weight:600;">+${allPats.length - maxPreview} reglas más</span>` : '');
    const isEn = !!rule.enabled;
    const isFirstInGroup = idx === 0 || !!rules[idx - 1].enabled !== isEn;
    const isLastInGroup  = idx === rules.length - 1 || !!rules[idx + 1].enabled !== isEn;
    let sepHtml = '';
    if (!isEn && !shownInactiveSep && idx > 0) {
      shownInactiveSep = true;
      sepHtml = `<div style="margin:6px 0 2px; font-size:12px; font-weight:600; color:var(--text-secondary);">Reglas desactivadas (en espera)</div>`;
    }
    const badgeCls = rule.target === 'block' ? 'err' : (rule.target === 'direct' ? '' : (ti.active ? 'ok' : 'warn'));
    return sepHtml + `
      <div class="oc-row-item ${isEn ? '' : 'disabled'}">
        <div style="display:flex; align-items:flex-start; gap:10px; flex:1; min-width:240px;">
          <label class="oc-switch" title="${isEn ? 'Regla activa' : 'Regla apagada'}">
            <input type="checkbox" ${isEn ? 'checked' : ''} onchange="toggleRule('${esc(rule.id)}', this.checked)">
            <span class="oc-switch-slider"></span>
          </label>
          <div style="min-width:0; flex:1;">
            <div style="display:flex; align-items:center; gap:7px; flex-wrap:wrap; font-size:13px; font-weight:700; color:var(--text-primary);">
              <span>${esc(rule.name)}</span>
              <span class="oc-badge">${esc(mt)} · ${allPats.length}</span>
              <span class="oc-badge ${badgeCls}">→ ${esc(ti.label)}</span>
            </div>
            <div class="oc-chip-row">${pats}</div>
          </div>
        </div>
        <div style="display:flex; gap:5px; align-items:center; flex-wrap:wrap;">
          <select class="oc-select-sm oc-inline-select" onchange="setRuleTarget('${esc(rule.id)}', this.value)" title="Cambiar destino de esta categoría">
            ${buildTargetOptionsHtml(rule.target || 'direct')}
          </select>
          <button type="button" class="icon-btn" onclick="moveRule('${esc(rule.id)}','up')" ${isFirstInGroup ? 'disabled' : ''} title="Subir prioridad" style="font-size:12px;">↑</button>
          <button type="button" class="icon-btn" onclick="moveRule('${esc(rule.id)}','down')" ${isLastInGroup ? 'disabled' : ''} title="Bajar prioridad" style="font-size:12px;">↓</button>
          <button type="button" class="icon-btn" onclick="openRuleModal('${esc(rule.id)}')" title="Editar regla">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
          </button>
          <button type="button" class="icon-btn" onclick="deleteRule('${esc(rule.id)}','${esc(rule.name)}')" title="Eliminar regla" style="color:var(--error-color);">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>
          </button>
        </div>
      </div>
    `;
  }).join('');
}

function renderTunnels(list) {
  const wrap = document.getElementById('tunnel-list');
  const running = list.filter(t => t.runtime.status === 'running').length;
  const stopped = list.filter(t => t.runtime.status === 'stopped').length;
  document.getElementById('stat-total').textContent = list.length;
  document.getElementById('tab-srv-count').textContent = list.length;
  document.getElementById('stat-running').textContent = running;
  document.getElementById('stat-stopped').textContent = stopped;

  if (!list.length) {
    wrap.innerHTML = `<div class="empty">No hay túneles configurados. Pulsa <b>+ Nuevo</b> para crear uno.</div>`;
    return;
  }

  wrap.innerHTML = list.map(t => {
    const st = t.runtime.status;
    const dotCls = st === 'running' ? 'dot-running' : (st === 'connecting' ? 'dot-connecting' : 'dot-stopped');
    const stTitle = st === 'running' ? 'Activo' : (st === 'connecting' ? 'Conectando...' : 'Detenido');
    const isBusy = st !== 'stopped';
    const uri = `socks5://${t.listen_host}:${t.listen_port}`;

    const isXray = (t.type || 'ssh') === 'xray';
    const protoBadge = isXray ? (t.proto || 'xray').toUpperCase() : 'SSH';
    const remoteText = isXray
      ? (t.remote_label || 'Xray URI')
      : `${t.ssh_user}@${t.ssh_host}:${t.ssh_port}`;

    return `
      <div class="tunnel-card">
        <div class="tunnel-top">
          <div class="tunnel-info">
            <div class="tunnel-name">
              <span class="dot ${dotCls}" title="${stTitle}"></span>
              <span>${esc(t.name)}</span>
              <span class="proto-tag">${esc(protoBadge)}</span>
              <button class="uri-chip" onclick="copyRaw('${esc(uri)}')" title="Copiar ${esc(uri)}">
                <span>${esc(uri)}</span>
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
              ${formatPingBadge(t.id)}
              ${t.runtime.uptime ? `<span class="uptime-tag">${esc(t.runtime.uptime)}</span>` : ''}
            </div>
            <div class="tunnel-meta">
              <span class="mono">${esc(remoteText)}</span>
              ${t.runtime.ssh_pid ? `<span class="sep">·</span><span>PID <span class="mono">${t.runtime.ssh_pid}</span></span>` : ''}
              ${t.notes ? `<span class="sep">·</span><span>${esc(t.notes)}</span>` : ''}
            </div>
          </div>
          <div class="actions">
            ${isBusy
              ? `<button class="btn btn-sm btn-toggle-stop" onclick="doAction('${esc(t.id)}','stop')">Detener</button>
                 <button class="btn btn-icon" onclick="doAction('${esc(t.id)}','restart')" title="Reiniciar">
                   <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
                 </button>`
              : `<button class="btn btn-sm btn-toggle-start" onclick="doAction('${esc(t.id)}','start')">Iniciar</button>`
            }
            <button class="btn btn-icon" onclick="openTestModal('${esc(t.id)}')" ${t.runtime.port_open ? '' : 'disabled'} title="Probar cURL">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
            </button>
            <button class="btn btn-icon" onclick="openFormModal('${esc(t.id)}')" title="Editar">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
            </button>
            <button class="btn btn-icon" onclick="openLogsModal('${esc(t.id)}')" title="Logs">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>
            </button>
            <button class="btn btn-icon" onclick="openExportModal('${esc(t.id)}')" title="Código PHP / Systemd">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
            </button>
            <button class="btn btn-icon danger" onclick="deleteTunnel('${esc(t.id)}','${esc(t.name)}')" title="Eliminar">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>
            </button>
          </div>
        </div>
        ${t.runtime.last_log ? `<div class="last-log mono">${esc(t.runtime.last_log)}</div>` : ''}
      </div>
    `;
  }).join('');
}

async function doAction(id, action) {
  try {
    toast('Aplicando "' + action + '"...');
    await api('action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, action})
    });
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function deleteTunnel(id, name) {
  if (!confirm(`¿Eliminar el túnel "${name}"?`)) return;
  await doAction(id, 'delete');
}


function switchPluginTab(tab) {
  activePluginTab = tab;
  ['op', 'traffic', 'dns', 'bw', 'dash', 'ipv6', 'geo', 'auto', 'dev'].forEach(k => {
    const btn = document.getElementById('pstab-' + k);
    const pane = document.getElementById('ps-pane-' + k);
    if (btn) btn.classList.toggle('active', k === tab);
    if (pane) pane.style.display = k === tab ? (k === 'dev' ? 'block' : 'grid') : 'none';
  });
}

function switchOwTab(tab) {
  ['gen', 'dns', 'meta', 'rules'].forEach(k => {
    const btn = document.getElementById('owtab-' + k);
    const pane = document.getElementById('ow-pane-' + k);
    if (btn) btn.classList.toggle('active', k === tab);
    if (pane) pane.style.display = k === tab ? (k === 'rules' ? 'block' : 'grid') : 'none';
  });
}

function getDashboardPanelUrl(panel) {
  const r = routerCache || {};
  const host = (r.db_forward_domain && r.db_forward_port) ? r.db_forward_domain : ((r.listen_host && r.listen_host !== '0.0.0.0') ? r.listen_host : (window.location.hostname || '127.0.0.1'));
  const port = (r.db_forward_domain && r.db_forward_port) ? r.db_forward_port : (r.cn_port || 9090);
  const sec = r.dashboard_secret ? ('&secret=' + encodeURIComponent(r.dashboard_secret)) : '';
  if (panel === 'dashboard') panel = (r.default_dashboard && r.default_dashboard !== 'dashboard') ? r.default_dashboard : 'yacd';
  if (panel === 'yacd') return `ui/yacd/?hostname=${encodeURIComponent(host)}&port=${port}${sec}`;
  if (panel === 'metacubexd') return `ui/metacubexd/#/setup?hostname=${encodeURIComponent(host)}&port=${port}${sec}`;
  return `ui/zashboard/#/setup?hostname=${encodeURIComponent(host)}&port=${port}${sec}`;
}

function openExternalDashboard(panel) {
  window.open(getDashboardPanelUrl(panel), '_blank');
}

function copyControlPanelUrl() {
  const def = (routerCache && routerCache.default_dashboard) || 'zashboard';
  copyRaw(getDashboardPanelUrl(def), 'Dirección de Control Panel copiada');
}

function populatePluginSettings(r) {
  const badge = document.getElementById('ps-active-profile-badge');
  if (badge) badge.textContent = (r.active_profile || 'default') + '.yaml';
  const setVal = (id, v) => { const el = document.getElementById(id); if (el && document.activeElement !== el) el.value = v ?? ''; };
  const setChk = (id, v) => { const el = document.getElementById(id); if (el && document.activeElement !== el) el.checked = !!v; };

  setVal('ps-proxy-mode', r.proxy_mode || 'rule');
  setVal('ps-log-level', r.log_level || 'warning');
  setVal('ps-delay-start', r.delay_start ?? 0);
  setVal('ps-log-size', r.log_size_kb ?? 1024);
  setChk('ps-udp', r.udp_proxy !== false);
  setChk('ps-sniffer', r.sniffer !== false);
  setChk('ps-auto-sys', r.auto_system_proxy !== false);

  setVal('ps-china-ip', r.china_ip_route || '0');
  setVal('ps-listen-host', r.listen_host || '127.0.0.1');
  setChk('ps-disable-quic', !!r.disable_quic);
  setChk('ps-bypass-lan', r.bypass_lan !== false);
  setChk('ps-router-self', r.router_self_proxy !== false);
  setChk('ps-skip-proxy', !!r.skip_proxy_address);
  setChk('ps-common-only', !!r.common_ports_only);
  setVal('ps-common-ports', r.common_ports || '21,22,23,53,80,123,143,443,465,587,853,993,995,8080,8443');

  setVal('ps-dns-server', r.dns_server || '1.1.1.1');
  setVal('ps-fakeip-range', r.fakeip_range || '198.18.0.1/16');
  setChk('ps-respect', r.respect_rules !== false);
  setVal('ps-custom-dns-bypass', r.custom_dns_bypass || '');

  setVal('ps-wan-ac-mode', r.wan_ac_mode || '0');
  setVal('ps-wan-black-ports', r.wan_ac_black_ports || '');
  setVal('ps-wan-black-ips', r.wan_ac_black_ips || '');

  setVal('ps-default-dash', r.default_dashboard || 'zashboard');
  setVal('ps-cn-port', r.cn_port || 9090);
  setVal('ps-api-port', r.api_port || 10085);
  setVal('ps-secret', r.dashboard_secret || '');
  setVal('ps-db-domain', r.db_forward_domain || '');
  setVal('ps-db-port', r.db_forward_port ?? 0);
  setChk('ps-db-ssl', !!r.db_forward_ssl);

  setChk('ps-ipv6', !!r.ipv6_enable);
  setChk('ps-ipv6-dns', !!r.ipv6_dns);

  setVal('ps-geoip-url', r.geoip_custom_url || 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat');
  setVal('ps-geosite-url', r.geosite_custom_url || 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat');

  setChk('ps-auto-restart', !!r.auto_restart);
  setVal('ps-restart-week', r.auto_restart_week || '*');
  setVal('ps-restart-hour', r.auto_restart_hour ?? 4);

  // Overwrite Settings fields
  setVal('ow-socks-port', r.socks_port || 1070);
  setVal('ow-http-port', r.http_port ?? 7890);
  setVal('ow-auth-user', r.proxy_auth_user || '');
  setVal('ow-auth-pass', r.proxy_auth_pass || '');
  setVal('ow-tolerance', r.urltest_tolerance ?? 0);
  setVal('ow-interval', r.urltest_interval ?? 30);
  setVal('ow-test-url', r.urltest_url || 'https://www.gstatic.com/generate_204');
  setVal('ow-fakeip-mode', r.fakeip_filter_mode || 'blacklist');
  setVal('ow-custom-hosts', r.custom_hosts || '');
  setVal('ow-global-ua', r.global_ua || '0');
  setVal('ow-geo-loader', r.geodata_loader || 'standard');
  setChk('ow-tcp-concurrent', !!r.enable_tcp_concurrent);
  setChk('ow-unified-delay', !!r.enable_unified_delay);
  setVal('ps-overwrite-rules', r.overwrite_rules || '');

  setChk('sub-auto-upd', !!r.auto_sub_update);
  setVal('sub-interval', r.auto_sub_interval ?? 60);

  const subs = r.subscriptions || [];
  const subsList = document.getElementById('ps-subs-list');
  if (subsList) {
    subsList.innerHTML = subs.length
      ? subs.map(s => `
          <div class="oc-row-item">
            <div style="min-width:0; flex:1;">
              <div style="font-size:13px; font-weight:700;">${esc(s.name)}</div>
              <div class="mono" style="font-size:11px; color:var(--text-secondary); word-break:break-all;">${esc(s.url)}</div>
              ${s.updated_at ? `<div style="font-size:10px; color:var(--text-secondary);">Actualizado: ${esc(s.updated_at.replace('T',' ').slice(0,19))}</div>` : ''}
            </div>
            <div style="display:flex; gap:6px;">
              <button type="button" class="btn btn-sm btn-primary" onclick="updateSubscription('${esc(s.id)}')">↻ Actualizar</button>
              <button type="button" class="btn btn-sm btn-toggle-stop" onclick="deleteSubscription('${esc(s.id)}')">Eliminar</button>
            </div>
          </div>
        `).join('')
      : `<div class="oc-empty">Sin suscripciones guardadas. Agrega una URL Clash YAML arriba.</div>`;
  }

  // Config Manage table
  const cmBody = document.getElementById('cm-profiles-tbody');
  if (cmBody) {
    const profs = r.profiles || [];
    cmBody.innerHTML = profs.map(pr => `
      <tr>
        <td class="mono">${esc(pr.name)}.yaml</td>
        <td>${pr.active ? `<span class="target-pill">Activo</span>` : `<span class="target-pill direct">Guardado</span>`}</td>
        <td>${pr.rules_count ?? 0} reglas · ${pr.groups_count ?? 0} grupos</td>
        <td class="mono">${esc((pr.updated_at || '').replace('T', ' ').slice(0, 19) || '--')}</td>
        <td style="white-space:nowrap;">
          ${pr.active ? '' : `<button type="button" class="btn btn-sm btn-primary" onclick="switchProfileByName('${esc(pr.name)}')">Switch</button> `}
          <button type="button" class="btn btn-sm" onclick="openYamlEditorModal('full')">Editar</button>
          <button type="button" class="btn btn-sm" onclick="window.open('?api=router_yaml_export&scope=full&download=1','_blank')">⬇ YAML</button>
          ${pr.active ? '' : `<button type="button" class="btn btn-sm btn-toggle-stop" onclick="deleteProfileByName('${esc(pr.name)}')">Eliminar</button>`}
        </td>
      </tr>
    `).join('');
  }

  if (geoStatusCache) {
    const gi = geoStatusCache.geoip || {};
    const gs = geoStatusCache.geosite || {};
    const giEl = document.getElementById('ps-geoip-info');
    const gsEl = document.getElementById('ps-geosite-info');
    if (giEl) giEl.textContent = gi.exists ? `${gi.size_kb} KB · ${(gi.updated_at || '').slice(0,10)}` : 'No encontrado';
    if (gsEl) gsEl.textContent = gs.exists ? `${gs.size_kb} KB · ${(gs.updated_at || '').slice(0,10)}` : 'No encontrado';
  }

  const logSel = document.getElementById('ps-log-target');
  if (logSel && document.activeElement !== logSel) {
    const prev = logSel.value || '__router__';
    logSel.innerHTML = `<option value="__router__">OpenClash Router (Principal)</option>` +
      tunnelsCache.map(t => `<option value="${esc(t.id)}">${esc(t.name)} (:${t.listen_port})</option>`).join('');
    logSel.value = prev;
  }
}

async function deleteProfileByName(name) {
  if (!confirm(`¿Eliminar el perfil "${name}.yaml"?`)) return;
  try {
    await api('router_profile_delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name})
    });
    toast(`Perfil "${name}" eliminado`);
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function restoreBackupFile(ev) {
  const file = ev.target.files && ev.target.files[0];
  if (!file) return;
  try {
    const json = JSON.parse(await file.text());
    await api('router_backup_restore', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(json)
    });
    toast('Backup restaurado correctamente');
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error restaurando backup: ' + e.message);
  } finally {
    ev.target.value = '';
  }
}

async function loadDebugSnapshot() {
  const box = document.getElementById('ps-debug-box');
  if (box) box.textContent = 'Generando reporte de diagnóstico...';
  try {
    const res = await api('router_debug_snapshot');
    if (box) box.textContent = res.snapshot || '';
  } catch (e) {
    if (box) box.textContent = 'Error: ' + e.message;
  }
}

async function savePluginSettingsQuick() {
  await saveRouterPatch({
    auto_sub_update: document.getElementById('sub-auto-upd').checked,
    auto_sub_interval: parseInt(document.getElementById('sub-interval').value, 10) || 60,
  }, () => 'Preferencia de actualización automática guardada');
}

async function saveOverwriteSettings() {
  try {
    const res = await saveRouterPatch({
      socks_port: parseInt(document.getElementById('ow-socks-port').value, 10) || 1070,
      http_port: parseInt(document.getElementById('ow-http-port').value, 10) || 0,
      proxy_auth_user: document.getElementById('ow-auth-user').value,
      proxy_auth_pass: document.getElementById('ow-auth-pass').value,
      urltest_tolerance: parseInt(document.getElementById('ow-tolerance').value, 10) || 0,
      urltest_interval: parseInt(document.getElementById('ow-interval').value, 10) || 30,
      urltest_url: document.getElementById('ow-test-url').value,
      fakeip_filter_mode: document.getElementById('ow-fakeip-mode').value,
      custom_hosts: document.getElementById('ow-custom-hosts').value,
      global_ua: document.getElementById('ow-global-ua').value,
      geodata_loader: document.getElementById('ow-geo-loader').value,
      enable_tcp_concurrent: document.getElementById('ow-tcp-concurrent').checked,
      enable_unified_delay: document.getElementById('ow-unified-delay').checked,
      overwrite_rules: document.getElementById('ps-overwrite-rules').value,
    }, r => r.reloaded ? 'Overwrite Settings aplicados y Core recargado' : 'Overwrite Settings guardados');
    if (res && res.router) populatePluginSettings(res.router);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function savePluginSettings() {
  const btn = document.getElementById('ps-save-btn');
  if (btn) btn.disabled = true;
  try {
    const payload = {
      proxy_mode: document.getElementById('ps-proxy-mode').value,
      log_level: document.getElementById('ps-log-level').value,
      delay_start: parseInt(document.getElementById('ps-delay-start').value, 10) || 0,
      log_size_kb: parseInt(document.getElementById('ps-log-size').value, 10) || 1024,
      udp_proxy: document.getElementById('ps-udp').checked,
      sniffer: document.getElementById('ps-sniffer').checked,
      auto_system_proxy: document.getElementById('ps-auto-sys').checked,
      china_ip_route: document.getElementById('ps-china-ip').value,
      listen_host: document.getElementById('ps-listen-host').value,
      disable_quic: document.getElementById('ps-disable-quic').checked,
      bypass_lan: document.getElementById('ps-bypass-lan').checked,
      router_self_proxy: document.getElementById('ps-router-self').checked,
      skip_proxy_address: document.getElementById('ps-skip-proxy').checked,
      common_ports_only: document.getElementById('ps-common-only').checked,
      common_ports: document.getElementById('ps-common-ports').value,
      dns_server: document.getElementById('ps-dns-server').value,
      fakeip_range: document.getElementById('ps-fakeip-range').value,
      respect_rules: document.getElementById('ps-respect').checked,
      custom_dns_bypass: document.getElementById('ps-custom-dns-bypass').value,
      wan_ac_mode: document.getElementById('ps-wan-ac-mode').value,
      wan_ac_black_ports: document.getElementById('ps-wan-black-ports').value,
      wan_ac_black_ips: document.getElementById('ps-wan-black-ips').value,
      default_dashboard: document.getElementById('ps-default-dash').value,
      cn_port: parseInt(document.getElementById('ps-cn-port').value, 10) || 9090,
      api_port: parseInt(document.getElementById('ps-api-port').value, 10) || 10085,
      dashboard_secret: document.getElementById('ps-secret').value,
      db_forward_domain: document.getElementById('ps-db-domain').value,
      db_forward_port: parseInt(document.getElementById('ps-db-port').value, 10) || 0,
      db_forward_ssl: document.getElementById('ps-db-ssl').checked,
      ipv6_enable: document.getElementById('ps-ipv6').checked,
      ipv6_dns: document.getElementById('ps-ipv6-dns').checked,
      geoip_custom_url: document.getElementById('ps-geoip-url').value,
      geosite_custom_url: document.getElementById('ps-geosite-url').value,
      auto_restart: document.getElementById('ps-auto-restart').checked,
      auto_restart_week: document.getElementById('ps-restart-week').value,
      auto_restart_hour: parseInt(document.getElementById('ps-restart-hour').value, 10) || 4,
    };
    const res = await saveRouterPatch(
      payload,
      r => r.reloaded ? 'Plugin Settings guardados y Core recargado' : 'Plugin Settings guardados'
    );
    if (res && res.router) populatePluginSettings(res.router);
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function flushDnsCache() {
  try {
    toast('Limpiando caché DNS...');
    await api('router_flush_dns', {method: 'POST'});
    toast('Caché DNS limpiada');
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function checkWebsites() {
  const btn = document.getElementById('oc-webchk-btn');
  const box = document.getElementById('oc-webchk-box');
  if (btn) btn.disabled = true;
  try {
    const res = await api('router_website_check');
    const r = (res.data && res.data.results) || {};
    const labels = {google: 'Google', youtube: 'YouTube', github: 'GitHub', cloudflare: 'Cloudflare'};
    box.innerHTML = Object.entries(labels).map(([k, name]) => {
      const it = r[k] || {};
      const cls = it.ok ? 'sk-text-success' : 'sk-text-error';
      const txt = it.ok ? `${it.latency_ms} ms` : 'Error';
      return `<div class="myip-check-item" style="min-height:66px; padding:8px;"><div class="ip-state_title">${name}</div><div class="myip-status-result" style="min-height:auto;"><span class="${cls}">${txt}</span></div></div>`;
    }).join('');
  } catch (e) {
    toast('Error Website Check: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function saveSubscription() {
  try {
    const name = document.getElementById('sub-name').value.trim();
    const url = document.getElementById('sub-url').value.trim();
    await api('router_sub_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name, url})
    });
    document.getElementById('sub-name').value = '';
    document.getElementById('sub-url').value = '';
    toast('Suscripción guardada');
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function updateSubscription(id) {
  try {
    toast('Descargando e importando suscripción YAML...');
    const res = await api('router_sub_update', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id})
    });
    toast(`Suscripción aplicada (${res.servers_saved} servers · ${res.rules_saved} reglas)`);
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function deleteSubscription(id) {
  if (!confirm('¿Eliminar esta suscripción?')) return;
  try {
    await api('router_sub_delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id})
    });
    toast('Suscripción eliminada');
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function uploadLocalYamlFile(ev) {
  const file = ev.target.files && ev.target.files[0];
  if (!file) return;
  try {
    const yaml = await file.text();
    const profName = file.name.replace(/\.(ya?ml|txt)$/i, '').toLowerCase().replace(/[^a-z0-9._-]/g, '-');
    await api('router_profile_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: profName})
    });
    const res = await api('router_yaml_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({scope: 'full', yaml})
    });
    toast(`YAML "${file.name}" importado (${res.servers_saved} servers · ${res.rules_saved} reglas)`);
    await refreshList();
    if (routerCache) populatePluginSettings(routerCache);
  } catch (e) {
    toast('Error importando YAML: ' + e.message);
  } finally {
    ev.target.value = '';
  }
}

async function updateGeoNow() {
  const btn = document.getElementById('ps-geo-btn');
  if (btn) btn.disabled = true;
  toast('Descargando GeoIP.dat y GeoSite.dat desde GitHub...');
  try {
    const res = await api('router_geo_update', {method: 'POST'});
    geoStatusCache = res.geo_status || null;
    if (routerCache) populatePluginSettings(routerCache);
    toast('Bases GeoIP & GeoSite actualizadas correctamente');
  } catch (e) {
    toast('Error actualizando GEO: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadInlineLogs() {
  const sel = document.getElementById('ps-log-target');
  const box = document.getElementById('ps-logs-box');
  if (!box) return;
  const id = (sel && sel.value) || '__router__';
  try {
    const data = await api('logs&id=' + encodeURIComponent(id));
    box.textContent = (data.lines && data.lines.length) ? data.lines.join('\n') : '(sin registros todavía)';
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    box.textContent = 'Error: ' + e.message;
  }
}

function openModal(id) { document.getElementById(id).classList.add('open'); }
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

let xrayInputMode = 'uri';
let tunnelModalIsEdit = false;

function setXrayInputMode(mode) {
  const prev = xrayInputMode;
  xrayInputMode = mode === 'manual' ? 'manual' : 'uri';
  document.getElementById('xray-mode-uri-btn').classList.toggle('active', xrayInputMode === 'uri');
  document.getElementById('xray-mode-manual-btn').classList.toggle('active', xrayInputMode === 'manual');
  document.getElementById('xray-uri-box').style.display = xrayInputMode === 'uri' ? 'block' : 'none';
  document.getElementById('xray-manual-box').style.display = xrayInputMode === 'manual' ? 'block' : 'none';
  const isXray = (document.getElementById('f-type').value || 'ssh') === 'xray';
  document.getElementById('f-uri').required = isXray && xrayInputMode === 'uri' && !tunnelModalIsEdit;

  if (xrayInputMode === 'manual' && prev !== 'manual') {
    populateManualFromUri(document.getElementById('f-uri').value.trim());
    updateXrayManualFields();
  } else if (xrayInputMode === 'uri' && prev === 'manual') {
    try {
      const generated = buildManualXrayUriOrJson(false);
      if (generated) {
        document.getElementById('f-uri').value = generated;
        onUriInput();
      }
    } catch (_) {}
  }
}

function updateXrayManualFields() {
  const proto = document.getElementById('xm-proto').value;
  const net = document.getElementById('xm-net').value;
  const secEl = document.getElementById('xm-sec');
  const isUpstream = proto === 'socks' || proto === 'http';
  const isSS = proto === 'shadowsocks';
  const isStreamProto = proto === 'vless' || proto === 'trojan' || proto === 'vmess';

  if ((isSS || proto === 'socks') && secEl.value !== 'none') {
    secEl.value = 'none';
  }
  const sec = secEl.value;

  document.getElementById('xm-user-wrap').style.display = isUpstream ? 'block' : 'none';
  document.getElementById('xm-secret-wrap').classList.toggle('full', !isUpstream);
  document.getElementById('xm-secret-label').textContent =
    proto === 'vless' || proto === 'vmess' ? 'UUID *'
    : (isUpstream ? 'Contraseña (opcional)' : 'Contraseña / Password *');
  document.getElementById('xm-method-wrap').style.display = (isSS || proto === 'vmess') ? 'block' : 'none';
  if (isSS && (!document.getElementById('xm-method').value || document.getElementById('xm-method').value === 'auto')) {
    document.getElementById('xm-method').value = 'aes-256-gcm';
  } else if (proto === 'vmess' && !document.getElementById('xm-method').value) {
    document.getElementById('xm-method').value = 'auto';
  }
  document.getElementById('xm-flow-wrap').style.display = proto === 'vless' ? 'block' : 'none';
  document.getElementById('xm-net-wrap').style.display = isStreamProto ? 'block' : 'none';
  document.getElementById('xm-sec-wrap').style.display = (isStreamProto || proto === 'http') ? 'block' : 'none';

  const hasPathNet = isStreamProto && net !== 'tcp';
  const hasWsHost = isStreamProto && ['ws', 'httpupgrade', 'xhttp'].includes(net);
  document.getElementById('xm-wshost-wrap').style.display = hasWsHost ? 'block' : 'none';
  document.getElementById('xm-path-wrap').style.display = hasPathNet ? 'block' : 'none';
  document.getElementById('xm-path-label').textContent = net === 'grpc' ? 'gRPC ServiceName' : 'Path';

  const showTlsFields = (isStreamProto || proto === 'http') && (sec === 'tls' || sec === 'reality');
  document.getElementById('xm-sni-wrap').style.display = showTlsFields ? 'block' : 'none';
  document.getElementById('xm-fp-wrap').style.display = showTlsFields ? 'block' : 'none';
  document.getElementById('xm-pbk-wrap').style.display = isStreamProto && sec === 'reality' ? 'block' : 'none';
  document.getElementById('xm-sid-wrap').style.display = isStreamProto && sec === 'reality' ? 'block' : 'none';
  document.getElementById('xm-insecure-wrap').style.display = showTlsFields && sec === 'tls' ? 'flex' : 'none';
}

function populateManualFromUri(raw) {
  if (!raw) {
    document.getElementById('xm-proto').value = 'vless';
    document.getElementById('xm-host').value = '';
    document.getElementById('xm-port').value = 443;
    document.getElementById('xm-secret').value = '';
    document.getElementById('xm-user').value = '';
    document.getElementById('xm-net').value = 'tcp';
    document.getElementById('xm-sec').value = 'tls';
    return;
  }
  try {
    if (raw.startsWith('{') || raw.startsWith('[')) {
      const obj = JSON.parse(raw);
      const ob = Array.isArray(obj.outbounds) ? obj.outbounds[0] : (Array.isArray(obj) ? obj[0] : obj);
      if (!ob || typeof ob !== 'object') return;
      const proto = String(ob.protocol || ob.proto || 'vless').toLowerCase();
      document.getElementById('xm-proto').value = proto === 'ss' ? 'shadowsocks' : (proto === 'socks5' ? 'socks' : proto);
      const v = ob.settings?.vnext?.[0];
      const s = ob.settings?.servers?.[0];
      const host = v?.address || s?.address || ob.address || ob.server || '';
      const port = v?.port || s?.port || ob.port || 443;
      document.getElementById('xm-host').value = host;
      document.getElementById('xm-port').value = port;
      const u0 = v?.users?.[0] || s?.users?.[0] || {};
      document.getElementById('xm-user').value = u0.user || ob.username || ob.user || '';
      document.getElementById('xm-secret').value = u0.id || u0.pass || s?.password || ob.id || ob.password || '';
      document.getElementById('xm-method').value = s?.method || u0.security || ob.method || ob.cipher || (proto === 'vmess' ? 'auto' : 'aes-256-gcm');
      document.getElementById('xm-flow').value = u0.flow || ob.flow || '';
      const st = ob.streamSettings || {};
      document.getElementById('xm-net').value = st.network || ob.network || 'tcp';
      document.getElementById('xm-sec').value = st.security || ob.security || 'none';
      const tls = st.tlsSettings || {};
      const real = st.realitySettings || {};
      document.getElementById('xm-sni').value = tls.serverName || real.serverName || ob.sni || '';
      document.getElementById('xm-fp').value = tls.fingerprint || real.fingerprint || ob.fp || '';
      document.getElementById('xm-pbk').value = real.publicKey || ob.pbk || '';
      document.getElementById('xm-sid').value = real.shortId || ob.sid || '';
      document.getElementById('xm-insecure').checked = !!(tls.allowInsecure || ob.allowInsecure || tls.pinnedPeerCertSha256);
      const ws = st.wsSettings || st.httpupgradeSettings || st.xhttpSettings || {};
      document.getElementById('xm-path').value = ws.path || st.grpcSettings?.serviceName || ob.path || '/';
      document.getElementById('xm-wshost').value = ws.host || ws.headers?.Host || ob.host || '';
      return;
    }
    if (raw.startsWith('vmess://')) {
      const vm = JSON.parse(atob(raw.slice(8).trim()));
      document.getElementById('xm-proto').value = 'vmess';
      document.getElementById('xm-host').value = vm.add || '';
      document.getElementById('xm-port').value = vm.port || 443;
      document.getElementById('xm-secret').value = vm.id || '';
      document.getElementById('xm-method').value = vm.scy || 'auto';
      document.getElementById('xm-net').value = vm.net || 'tcp';
      document.getElementById('xm-sec').value = vm.tls === 'tls' ? 'tls' : 'none';
      document.getElementById('xm-wshost').value = vm.host || '';
      document.getElementById('xm-path').value = vm.path || '/';
      document.getElementById('xm-sni').value = vm.sni || vm.host || '';
      document.getElementById('xm-fp').value = vm.fp || '';
      document.getElementById('xm-insecure').checked = !!(vm.allowInsecure == 1 || vm.allowInsecure === true);
      return;
    }
    if (raw.startsWith('vless://') || raw.startsWith('trojan://')) {
      const u = new URL(raw);
      const p = raw.startsWith('trojan://') ? 'trojan' : 'vless';
      const q = u.searchParams;
      document.getElementById('xm-proto').value = p;
      document.getElementById('xm-host').value = u.hostname || '';
      document.getElementById('xm-port').value = u.port || 443;
      document.getElementById('xm-secret').value = decodeURIComponent(u.username || '');
      document.getElementById('xm-flow').value = q.get('flow') || '';
      document.getElementById('xm-net').value = q.get('type') || q.get('net') || 'tcp';
      document.getElementById('xm-sec').value = q.get('security') || (p === 'trojan' ? 'tls' : 'none');
      document.getElementById('xm-wshost').value = q.get('host') || '';
      document.getElementById('xm-path').value = q.get('serviceName') || q.get('path') || '/';
      document.getElementById('xm-sni').value = q.get('sni') || '';
      document.getElementById('xm-fp').value = q.get('fp') || '';
      document.getElementById('xm-pbk').value = q.get('pbk') || '';
      document.getElementById('xm-sid').value = q.get('sid') || '';
      document.getElementById('xm-insecure').checked = q.get('allowInsecure') === '1' || q.get('insecure') === '1';
    }
  } catch (_) {}
}

function buildManualXrayUriOrJson(strict = true) {
  const proto = document.getElementById('xm-proto').value;
  const host = document.getElementById('xm-host').value.trim();
  const port = parseInt(document.getElementById('xm-port').value, 10) || 443;
  const user = document.getElementById('xm-user').value.trim();
  const secret = document.getElementById('xm-secret').value.trim();
  const method = document.getElementById('xm-method').value.trim();
  const flow = document.getElementById('xm-flow').value.trim();
  const net = document.getElementById('xm-net').value || 'tcp';
  const sec = document.getElementById('xm-sec').value || 'none';
  const wsHost = document.getElementById('xm-wshost').value.trim();
  const path = document.getElementById('xm-path').value.trim() || '/';
  const sni = document.getElementById('xm-sni').value.trim();
  const fp = document.getElementById('xm-fp').value.trim();
  const pbk = document.getElementById('xm-pbk').value.trim();
  const sid = document.getElementById('xm-sid').value.trim();
  const insecure = document.getElementById('xm-insecure').checked;
  const label = (document.getElementById('f-name').value.trim() || host || proto);

  if (!host) {
    if (strict) throw new Error('Ingresa el servidor / host remoto');
    return '';
  }
  const needsSecret = !['socks', 'http'].includes(proto);
  if (needsSecret && !secret) {
    if (strict) throw new Error(proto === 'vless' || proto === 'vmess' ? 'Ingresa el UUID' : 'Ingresa la contraseña / password');
    return '';
  }
  if (sec === 'reality' && !pbk && strict) {
    throw new Error('Ingresa la Public Key (pbk) para Reality');
  }

  if (proto === 'vless' || proto === 'trojan') {
    const q = new URLSearchParams();
    if (proto === 'vless') {
      q.set('encryption', 'none');
      if (flow) q.set('flow', flow);
    }
    q.set('type', net);
    q.set('security', sec);
    if (net === 'grpc') {
      if (path) q.set('serviceName', path.replace(/^\/+/, ''));
    } else if (net !== 'tcp') {
      q.set('path', path);
      if (wsHost) q.set('host', wsHost);
    }
    if (sec === 'tls' || sec === 'reality') {
      if (sni) q.set('sni', sni);
      if (fp) q.set('fp', fp);
    }
    if (sec === 'tls' && insecure) q.set('allowInsecure', '1');
    if (sec === 'reality') {
      q.set('pbk', pbk);
      if (sid) q.set('sid', sid);
    }
    const hFmt = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
    return `${proto}://${encodeURIComponent(secret)}@${hFmt}:${port}?${q.toString()}#${encodeURIComponent(label)}`;
  }

  if (proto === 'vmess') {
    const vm = {
      v: '2', ps: label, add: host, port: String(port), id: secret,
      aid: '0', scy: method || 'auto', net, type: 'none',
      host: wsHost, path: net === 'grpc' ? path.replace(/^\/+/, '') : path,
      tls: sec === 'tls' ? 'tls' : '', sni
    };
    if (fp) vm.fp = fp;
    if (insecure && sec === 'tls') vm.allowInsecure = 1;
    return 'vmess://' + btoa(unescape(encodeURIComponent(JSON.stringify(vm))));
  }

  if (proto === 'shadowsocks') {
    return JSON.stringify({
      remarks: label,
      protocol: 'shadowsocks',
      settings: {
        servers: [{ address: host, port, method: method || 'aes-256-gcm', password: secret }]
      }
    }, null, 2);
  }

  const srv = { address: host, port };
  if (user || secret) srv.users = [{ user, pass: secret }];
  const ob = { remarks: label, protocol: proto, settings: { servers: [srv] } };
  if (proto === 'http' && sec === 'tls') {
    const tls = { serverName: sni || host };
    if (fp) tls.fingerprint = fp;
    if (insecure) tls.allowInsecure = true;
    ob.streamSettings = { network: 'tcp', security: 'tls', tlsSettings: tls };
  }
  return JSON.stringify(ob, null, 2);
}

function setTunnelType(type, isEdit = false) {
  tunnelModalIsEdit = !!isEdit;
  document.getElementById('f-type').value = type;
  document.getElementById('tab-ssh').classList.toggle('active', type === 'ssh');
  document.getElementById('tab-xray').classList.toggle('active', type === 'xray');

  const isXray = type === 'xray';
  document.getElementById('xray-fields').style.display = isXray ? 'block' : 'none';
  ['ssh-host-wrap', 'ssh-port-wrap', 'ssh-user-wrap', 'ssh-pass-wrap'].forEach(id => {
    document.getElementById(id).style.display = isXray ? 'none' : 'block';
  });

  document.getElementById('f-ssh-host').required = !isXray;
  document.getElementById('f-ssh-port').required = !isXray;
  document.getElementById('f-ssh-user').required = !isXray;
  document.getElementById('f-ssh-pass').required = !isXray && !isEdit;
  document.getElementById('f-uri').required = isXray && xrayInputMode === 'uri' && !isEdit;
}

function onUriInput() {
  const uri = document.getElementById('f-uri').value.trim();
  const nameInput = document.getElementById('f-name');
  const hint = document.getElementById('uri-hint');
  if (uri.startsWith('{') || uri.startsWith('[')) {
    try {
      const obj = JSON.parse(uri);
      if (hint) {
        hint.textContent = '(JSON válido)';
        hint.style.color = 'var(--green)';
      }
      if (!nameInput.value && obj && typeof obj === 'object') {
        const ob = Array.isArray(obj.outbounds) ? obj.outbounds[0] : (Array.isArray(obj) ? obj[0] : obj);
        const addr = ob?.settings?.vnext?.[0]?.address || ob?.settings?.servers?.[0]?.address || ob?.address || ob?.server || '';
        const candidate = obj.remarks || obj.ps || obj.name || ob?.tag || addr;
        if (candidate) nameInput.value = String(candidate);
      }
    } catch (_) {
      if (hint) {
        hint.textContent = '(JSON incompleto o inválido)';
        hint.style.color = 'var(--amber)';
      }
    }
    return;
  }
  if (hint) {
    hint.textContent = '*';
    hint.style.color = 'var(--muted)';
  }
  if (!nameInput.value && uri.includes('#')) {
    try {
      nameInput.value = decodeURIComponent(uri.split('#').pop());
    } catch (_) {}
  }
}

function formatXrayJsonField() {
  const el = document.getElementById('f-uri');
  const val = el.value.trim();
  if (!val) return;
  try {
    el.value = JSON.stringify(JSON.parse(val), null, 2);
    onUriInput();
  } catch (e) {
    toast('JSON inválido: ' + e.message);
  }
}

const XRAY_EXAMPLES = {
  vless_uri: 'vless://11111111-1111-1111-1111-111111111111@ejemplo.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&type=tcp#VLESS-Reality',
  trojan_uri: 'trojan://tu-password@ejemplo.com:443?security=tls&sni=cdn.ejemplo.com&type=ws&host=cdn.ejemplo.com&path=%2Ftrojan#Trojan-WS',
  vmess_uri: 'vmess://' + btoa(JSON.stringify({
    v: '2', ps: 'VMess-WS', add: 'ejemplo.com', port: '443',
    id: '11111111-1111-1111-1111-111111111111', aid: '0', scy: 'auto',
    net: 'ws', type: 'none', host: 'cdn.ejemplo.com', path: '/vmess',
    tls: 'tls', sni: 'cdn.ejemplo.com'
  })),
  vless_json: {
    remarks: 'Mi-VLESS-JSON',
    outbounds: [{
      protocol: 'vless',
      settings: {
        vnext: [{
          address: 'example.com',
          port: 443,
          users: [{
            id: '00000000-0000-0000-0000-000000000000',
            encryption: 'none',
            flow: 'xtls-rprx-vision'
          }]
        }]
      },
      streamSettings: {
        network: 'tcp',
        security: 'tls',
        tlsSettings: {
          serverName: 'example.com',
          fingerprint: 'firefox',
          alpn: ['h2', 'http/1.1'],
          allowInsecure: true
        }
      }
    }]
  },
  ss_json: {
    remarks: 'Shadowsocks-01',
    protocol: 'shadowsocks',
    settings: {
      servers: [{
        address: '198.51.100.20',
        port: 8388,
        method: 'aes-256-gcm',
        password: 'tu-password-ss'
      }]
    }
  },
  socks_json: {
    remarks: 'SOCKS5-Chain',
    protocol: 'socks',
    settings: {
      servers: [{
        address: '198.51.100.30',
        port: 1080,
        users: [{ user: 'usuario', pass: 'clave' }]
      }]
    }
  },
  http_json: {
    remarks: 'HTTP-Upstream',
    protocol: 'http',
    settings: {
      servers: [{
        address: '198.51.100.40',
        port: 8080,
        users: [{ user: 'usuario', pass: 'clave' }]
      }]
    }
  }
};

function insertXrayExample(kind) {
  const sample = XRAY_EXAMPLES[kind || 'vless_json'];
  if (!sample) return;
  const el = document.getElementById('f-uri');
  if (el.value.trim() && !confirm('¿Reemplazar el contenido actual con este ejemplo?')) return;
  el.value = typeof sample === 'string' ? sample : JSON.stringify(sample, null, 2);
  document.getElementById('f-name').value = '';
  onUriInput();
}

function insertXrayJsonExample() {
  insertXrayExample('vless_json');
}

function setSshPassVis(visible) {
  const inp = document.getElementById('f-ssh-pass');
  const eye = document.getElementById('f-ssh-pass-eye');
  inp.type = visible ? 'text' : 'password';
  if (eye) eye.style.color = visible ? 'var(--accent)' : '';
}

function toggleSshPassVis() {
  const inp = document.getElementById('f-ssh-pass');
  setSshPassVis(inp.type === 'password');
}

function openFormModal(id = '') {
  const f = document.getElementById('tunnel-form');
  f.reset();
  document.getElementById('f-id').value = id;
  if (id) {
    const t = tunnelsCache.find(x => x.id === id);
    if (!t) return;
    const type = t.type || 'ssh';
    document.getElementById('form-title').textContent = 'Editar Túnel: ' + t.name;
    document.getElementById('f-name').value = t.name;
    document.getElementById('f-listen-host').value = t.listen_host;
    document.getElementById('f-listen-port').value = t.listen_port;
    document.getElementById('f-auto').checked = !!t.auto_reconnect;
    document.getElementById('f-notes').value = t.notes || '';
    if (type === 'xray') {
      document.getElementById('f-uri').value = t.uri || '';
      document.getElementById('uri-hint').textContent = '*';
      setXrayInputMode('uri');
      setTunnelType('xray', true);
    } else {
      document.getElementById('f-ssh-host').value = t.ssh_host || '';
      document.getElementById('f-ssh-port').value = t.ssh_port || 22;
      document.getElementById('f-ssh-user').value = t.ssh_user || '';
      document.getElementById('f-ssh-pass').value = t.ssh_pass || '';
      document.getElementById('pass-hint').textContent = '*';
      setSshPassVis(true);
      setTunnelType('ssh', true);
    }
  } else {
    document.getElementById('form-title').textContent = 'Nuevo Túnel SOCKS5';
    document.getElementById('f-ssh-port').value = 22;
    document.getElementById('f-listen-host').value = '127.0.0.1';
    document.getElementById('f-listen-port').value = 1080 + tunnelsCache.length;
    document.getElementById('pass-hint').textContent = '*';
    document.getElementById('uri-hint').textContent = '*';
    document.getElementById('f-auto').checked = true;
    setSshPassVis(false);
    setXrayInputMode('uri');
    setTunnelType('ssh', false);
  }
  openModal('form-modal');
}

function openPassModal() {
  document.getElementById('pass-form').reset();
  openModal('pass-modal');
}

async function savePanelPassword(ev) {
  ev.preventDefault();
  const btn = document.getElementById('save-pass-btn');
  btn.disabled = true;
  try {
    await api('change_password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        current_password: document.getElementById('p-current').value,
        new_password: document.getElementById('p-new').value,
        confirm_password: document.getElementById('p-confirm').value,
      })
    });
    closeModal('pass-modal');
    toast('Contraseña de acceso actualizada');
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function doLogout() {
  try {
    await fetch('?api=logout', {method: 'POST'});
  } finally {
    location.reload();
  }
}

async function saveTunnel(ev) {
  ev.preventDefault();
  const btn = document.getElementById('save-btn');
  btn.disabled = true;
  try {
    const type = document.getElementById('f-type').value || 'ssh';
    const payload = {
      id: document.getElementById('f-id').value || null,
      type,
      name: document.getElementById('f-name').value,
      listen_host: document.getElementById('f-listen-host').value,
      listen_port: parseInt(document.getElementById('f-listen-port').value, 10),
      auto_reconnect: document.getElementById('f-auto').checked,
      notes: document.getElementById('f-notes').value,
    };
    if (type === 'xray') {
      payload.uri = xrayInputMode === 'manual'
        ? buildManualXrayUriOrJson(true)
        : document.getElementById('f-uri').value;
    } else {
      payload.ssh_host = document.getElementById('f-ssh-host').value;
      payload.ssh_port = parseInt(document.getElementById('f-ssh-port').value, 10);
      payload.ssh_user = document.getElementById('f-ssh-user').value;
      payload.ssh_pass = document.getElementById('f-ssh-pass').value;
    }
    const res = await api('save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    closeModal('form-modal');
    toast(res.restarted ? 'Túnel actualizado y reiniciado' : 'Túnel guardado');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

function openTestModal(id) {
  document.getElementById('test-id').value = id;
  document.getElementById('test-output').style.display = 'none';
  openModal('test-modal');
}

async function runTest() {
  const id = document.getElementById('test-id').value;
  const url = document.getElementById('test-url').value;
  const btn = document.getElementById('run-test-btn');
  btn.disabled = true;
  btn.textContent = 'Probando...';
  try {
    const endpoint = id === '__router__' ? 'router_test' : 'test';
    const data = await api(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, url})
    });
    const r = data.result;
    document.getElementById('test-output').style.display = 'block';
    const matchBadge = r.match
      ? `<span class="uri-chip" style="cursor:default; color:#fbbf24; border-color:rgba(245,158,11,.35); background:rgba(245,158,11,.1)">${esc(r.match.rule_name)} → ${esc(targetInfo(r.match.target).label)}</span>`
      : '';
    document.getElementById('test-badges').innerHTML = `
      <span class="uri-chip" style="cursor:default"><span class="dot ${r.ok ? 'dot-running' : 'dot-stopped'}"></span>HTTP ${r.http_code}</span>
      <span class="uri-chip" style="cursor:default">${r.latency_ms} ms</span>
      ${matchBadge}
      ${r.error ? `<span class="uri-chip" style="cursor:default; color:#f87171">${esc(r.error)}</span>` : ''}
    `;
    document.getElementById('test-body').textContent = r.body || '(sin respuesta)';
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Probar';
  }
}

function openLogsModal(id) {
  document.getElementById('logs-id').value = id;
  openModal('logs-modal');
  loadLogs();
}

async function loadLogs() {
  const id = document.getElementById('logs-id').value;
  const box = document.getElementById('logs-box');
  box.textContent = 'Cargando...';
  try {
    const data = await api('logs&id=' + encodeURIComponent(id));
    box.textContent = data.lines.length ? data.lines.join('\n') : '(sin registros todavía)';
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    box.textContent = 'Error: ' + e.message;
  }
}

async function openExportModal(id) {
  try {
    const data = await api('export&id=' + encodeURIComponent(id));
    document.getElementById('exp-php').textContent = data.php;
    document.getElementById('exp-systemd').textContent = data.systemd;
    openModal('export-modal');
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function copyRaw(text, label = 'Copiado: ' + text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => toast(label)).catch(() => fallbackCopy(text, label));
  } else {
    fallbackCopy(text, label);
  }
}

function fallbackCopy(text, label) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  ta.remove();
  toast(label);
}

function copyText(elId) {
  copyRaw(document.getElementById(elId).textContent, 'Copiado al portapapeles');
}

async function doRouterAction(action) {
  try {
    toast('Aplicando "' + action + '" al Gateway...');
    await api('router_action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action})
    });
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function saveRouterPatch(patch, okMsg) {
  if (!routerCache) return null;
  const payload = Object.assign({
    listen_host: routerCache.listen_host,
    socks_port: routerCache.socks_port,
    http_port: routerCache.http_port,
    global_target: routerCache.global_target || 'direct',
    proxy_mode: routerCache.proxy_mode || 'rule',
    sniffer: routerCache.sniffer !== false,
    disable_quic: !!routerCache.disable_quic,
    auto_system_proxy: routerCache.auto_system_proxy !== false,
  }, patch);
  const res = await api('router_save', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  if (okMsg) toast(okMsg(res));
  await refreshList();
  return res;
}

async function saveGlobalTarget() {
  if (!routerCache) return;
  const target = document.getElementById('oc-global-select').value;
  try {
    await saveRouterPatch(
      {global_target: target},
      res => res.reloaded ? 'Regla Global aplicada y recargada' : 'Regla Global guardada'
    );
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function setProxyMode(mode) {
  try {
    await saveRouterPatch(
      {proxy_mode: mode},
      res => `Proxy Mode: ${mode.toUpperCase()}${res.reloaded ? ' (recargado)' : ''}`
    );
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function saveSniffer(enabled) {
  try {
    await saveRouterPatch(
      {sniffer: !!enabled},
      res => `Sniffer ${enabled ? 'activado' : 'desactivado'}${res.reloaded ? ' y recargado' : ''}`
    );
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function saveDisableQuic(enabled) {
  try {
    await saveRouterPatch(
      {disable_quic: !!enabled},
      res => (enabled ? 'QUIC UDP:443 bloqueado' : 'QUIC UDP:443 permitido') + (res.reloaded ? ' y recargado' : '')
    );
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function saveAutoSystemProxy(enabled) {
  try {
    await saveRouterPatch(
      {auto_system_proxy: !!enabled},
      () => enabled ? 'Proxy sistema PC sincronizado (Auto)' : 'Modo Solo Local activado'
    );
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function pingAllTunnels() {
  const btn = document.getElementById('oc-ping-btn');
  if (btn) btn.disabled = true;
  toast('Probando latencia (generate_204) en todos los servidores...');
  try {
    const res = await api('router_ping', {method: 'POST'});
    pingCache = res.ping_cache || {};
    if (routerCache) renderOpenClash(routerCache);
    const okCount = Object.values(pingCache).filter(x => x && x.ok).length;
    toast(`Ping completado: ${okCount} servidor(es) respondieron`);
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function checkMyIp() {
  const btn = document.getElementById('oc-myip-btn');
  if (btn) btn.disabled = true;
  try {
    const res = await api('router_myip');
    myIpCache = res;
    if (routerCache) renderOpenClash(routerCache);
    toast(res.ip ? `IP Gateway: ${res.ip}` : 'No se pudo consultar My IP');
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function closeAllConnections() {
  try {
    toast('Cerrando conexiones activas y reiniciando sesiones...');
    await api('router_close_connections', {method: 'POST'});
    networkCache = {events: [], total: 0, by_server: [], by_rule: {}};
    if (document.getElementById('tab-net-count')) document.getElementById('tab-net-count').textContent = '0';
    await refreshList();
    toast('Conexiones cerradas');
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function downloadPacConfig() {
  window.open('?api=router_pac&download=1', '_blank');
  toast('Descargando openclash-pc.pac');
}

async function applyReyreTemplate(template) {
  if (!confirm(`¿Cargar la plantilla oficial "${template}" (crea grupos Failover/DualNet + reglas de servicios REYRE Mod) en el perfil activo?`)) return;
  try {
    toast('Cargando plantilla ' + template + '...');
    const res = await api('router_profile_apply_reyre', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({template})
    });
    toast(`Plantilla ${template} aplicada` + (res.reloaded ? ' y Gateway recargado' : ''));
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function openProfileModal() {
  document.getElementById('prof-name').value = (routerCache && routerCache.active_profile) || 'mi-perfil';
  openModal('profile-modal');
}

async function saveProfileForm(ev) {
  ev.preventDefault();
  const btn = document.getElementById('save-prof-btn');
  btn.disabled = true;
  try {
    const name = document.getElementById('prof-name').value;
    await api('router_profile_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name})
    });
    closeModal('profile-modal');
    toast(`Perfil "${name}" guardado`);
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function switchProfileByName(name) {
  try {
    const res = await api('router_profile_switch', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name})
    });
    toast(`Perfil cambiado a "${name}"` + (res.reloaded ? ' y Gateway recargado' : ''));
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function switchProfileSelected() {
  const sel = document.getElementById('oc-profile-select');
  if (sel && sel.value) switchProfileByName(sel.value);
}

function cycleProfile(delta) {
  const list = (routerCache && routerCache.profiles) || [];
  if (list.length < 2) {
    toast('Solo hay 1 perfil guardado');
    return;
  }
  const active = routerCache.active_profile || 'default';
  let idx = list.findIndex(p => p.name === active);
  if (idx < 0) idx = 0;
  const next = list[(idx + delta + list.length) % list.length];
  if (next) switchProfileByName(next.name);
}

async function openYamlEditorModal(scope = 'full') {
  yamlEditorScope = ['full', 'servers', 'rules'].includes(scope) ? scope : 'full';
  document.getElementById('yaml-tab-full').classList.toggle('active', yamlEditorScope === 'full');
  document.getElementById('yaml-tab-servers').classList.toggle('active', yamlEditorScope === 'servers');
  document.getElementById('yaml-tab-rules').classList.toggle('active', yamlEditorScope === 'rules');
  const titles = {
    full: 'Editor YAML OpenClash (Todo: Servers, Grupos y Reglas)',
    servers: 'Editor YAML — Servidores (proxies:)',
    rules: 'Editor YAML — Proxy Groups y Reglas',
  };
  document.getElementById('yaml-editor-title').textContent = titles[yamlEditorScope];
  const errEl = document.getElementById('yaml-editor-err');
  errEl.style.display = 'none';
  const box = document.getElementById('yaml-editor-box');
  box.value = '# Cargando YAML...';
  openModal('yaml-editor-modal');
  try {
    const res = await api('router_yaml_export&scope=' + encodeURIComponent(yamlEditorScope));
    box.value = res.yaml || '';
  } catch (e) {
    box.value = '';
    errEl.textContent = e.message;
    errEl.style.display = 'block';
  }
}

async function saveYamlEditor() {
  const btn = document.getElementById('save-yaml-btn');
  const errEl = document.getElementById('yaml-editor-err');
  errEl.style.display = 'none';
  btn.disabled = true;
  try {
    const res = await api('router_yaml_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        scope: yamlEditorScope,
        yaml: document.getElementById('yaml-editor-box').value,
      })
    });
    closeModal('yaml-editor-modal');
    toast(`YAML guardado (${res.servers_saved} servers · ${res.rules_saved} reglas)` + (res.reloaded ? ' y Gateway recargado' : ''));
    await refreshList();
  } catch (e) {
    errEl.textContent = e.message;
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false;
  }
}

function copyYamlEditor() {
  copyRaw(document.getElementById('yaml-editor-box').value, 'YAML copiado al portapapeles');
}

function downloadYamlEditor() {
  window.open('?api=router_yaml_export&scope=' + encodeURIComponent(yamlEditorScope) + '&download=1', '_blank');
}

async function openRawConfigModal() {
  openModal('raw-config-modal');
  document.getElementById('raw-config-box').textContent = 'Cargando...';
  try {
    rawConfigCache = await api('router_config_raw');
    loadRawConfigTab('xray');
  } catch (e) {
    document.getElementById('raw-config-box').textContent = 'Error: ' + e.message;
  }
}

async function loadRawConfigTab(tab) {
  const box = document.getElementById('raw-config-box');
  if (tab === 'pac') {
    const res = await api('router_pac');
    box.textContent = res.pac || '';
    return;
  }
  if (!rawConfigCache) return;
  box.textContent = JSON.stringify(tab === 'router' ? rawConfigCache.router_cfg : rawConfigCache.xray_config, null, 2);
}

async function setRuleTarget(id, target) {
  try {
    const res = await api('router_rule_target', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, target})
    });
    toast('Destino actualizado' + (res.reloaded ? ' y Gateway recargado' : ''));
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function clearNetworkQuick() {
  try {
    await api('router_network_clear', {method: 'POST'});
    networkCache = {events: [], total: 0, by_server: [], by_rule: {}};
    if (document.getElementById('tab-net-count')) document.getElementById('tab-net-count').textContent = '0';
    toast('Historial Network limpiado');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function openGroupModal(groupId = '') {
  document.getElementById('group-form').reset();
  document.getElementById('g-id').value = groupId;
  let selectedMembers = [];
  if (groupId && routerCache) {
    const g = (routerCache.groups || []).find(x => x.id === groupId);
    if (!g) return;
    document.getElementById('group-modal-title').textContent = 'Editar Grupo: ' + g.name;
    document.getElementById('g-name').value = g.name || '';
    document.getElementById('g-type').value = g.type || 'failover';
    document.getElementById('g-fallback').value = g.fallback || 'direct';
    selectedMembers = g.members || [];
  } else {
    document.getElementById('group-modal-title').textContent = 'Nuevo Grupo de Servidores';
    document.getElementById('g-type').value = 'failover';
    document.getElementById('g-fallback').value = 'direct';
  }
  const listEl = document.getElementById('g-members-list');
  if (!tunnelsCache.length) {
    listEl.innerHTML = `<div style="font-size:0.8rem; color:var(--muted);">No hay servidores SSH creados todavía.</div>`;
  } else {
    listEl.innerHTML = tunnelsCache.map(t => {
      const checked = selectedMembers.includes(t.id) ? 'checked' : '';
      const up = t.runtime && t.runtime.status === 'running';
      return `
        <label class="chk-item">
          <input type="checkbox" name="g_member" value="${esc(t.id)}" ${checked}>
          <span>${up ? '●' : '○'} <b>${esc(t.name)}</b> <span class="mono" style="color:var(--muted);">(:${t.listen_port})</span></span>
        </label>
      `;
    }).join('');
  }
  openModal('group-modal');
}

async function saveGroupForm(ev) {
  ev.preventDefault();
  const members = Array.from(document.querySelectorAll('#g-members-list input[name="g_member"]:checked')).map(el => el.value);
  if (!members.length) {
    toast('Selecciona al menos un servidor');
    return;
  }
  const btn = document.getElementById('save-group-btn');
  btn.disabled = true;
  try {
    const res = await api('router_group_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        id: document.getElementById('g-id').value,
        name: document.getElementById('g-name').value,
        type: document.getElementById('g-type').value,
        fallback: document.getElementById('g-fallback').value,
        members,
      })
    });
    closeModal('group-modal');
    toast(res.reloaded ? 'Grupo guardado y Gateway recargado' : 'Grupo guardado');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function deleteGroup(id) {
  const g = (routerCache && routerCache.groups || []).find(x => x.id === id);
  const name = g ? g.name : id;
  if (!confirm(`¿Eliminar el grupo "${name}"? Las reglas que lo usen quedarán apagadas.`)) return;
  try {
    const res = await api('router_group_delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id})
    });
    toast(res.reloaded ? 'Grupo eliminado y Gateway recargado' : 'Grupo eliminado');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function openRouterPortsModal() {
  if (!routerCache) return;
  document.getElementById('rp-host').value = routerCache.listen_host || '127.0.0.1';
  document.getElementById('rp-socks').value = routerCache.socks_port || 1070;
  document.getElementById('rp-http').value = routerCache.http_port ?? 7890;
  openModal('router-ports-modal');
}

async function saveRouterPorts(ev) {
  ev.preventDefault();
  if (!routerCache) return;
  const btn = document.getElementById('save-rp-btn');
  btn.disabled = true;
  try {
    await saveRouterPatch(
      {
        listen_host: document.getElementById('rp-host').value,
        socks_port: parseInt(document.getElementById('rp-socks').value, 10),
        http_port: parseInt(document.getElementById('rp-http').value, 10),
      },
      res => res.reloaded ? 'Puertos actualizados y Gateway recargado' : 'Puertos guardados'
    );
    closeModal('router-ports-modal');
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

function openRuleModal(ruleId = '') {
  document.getElementById('rule-form').reset();
  document.getElementById('r-id').value = ruleId;
  const sel = document.getElementById('r-target');
  const packsWrap = document.getElementById('r-reyre-packs');
  const packsList = document.getElementById('r-reyre-packs-list');
  if (ruleProvidersCache.length && !ruleId) {
    packsWrap.style.display = 'block';
    packsList.innerHTML = ruleProvidersCache.map(p =>
      `<span class="preset" onclick="importRuleProviderQuick('${esc(p.id)}')">${esc(p.emoji)} ${esc(p.name)} (${p.count})</span>`
    ).join('');
  } else {
    packsWrap.style.display = 'none';
  }
  if (ruleId && routerCache) {
    const r = (routerCache.rules || []).find(x => x.id === ruleId);
    if (!r) return;
    document.getElementById('rule-modal-title').textContent = 'Editar Regla: ' + r.name;
    document.getElementById('r-name').value = r.name || '';
    document.getElementById('r-match-type').value = r.match_type || 'domain';
    document.getElementById('r-patterns').value = (r.patterns || []).join(r.match_type === 'clash' ? '\n' : ', ');
    document.getElementById('r-enabled').checked = !!r.enabled;
    sel.innerHTML = buildTargetOptionsHtml(r.target || 'direct');
  } else {
    document.getElementById('rule-modal-title').textContent = 'Nueva Regla de Enrutamiento';
    document.getElementById('r-match-type').value = 'domain';
    document.getElementById('r-enabled').checked = true;
    const defaultTun = (routerCache && routerCache.groups && routerCache.groups.length)
      ? routerCache.groups[0].id
      : (tunnelsCache.length ? tunnelsCache[0].id : 'direct');
    sel.innerHTML = buildTargetOptionsHtml(defaultTun);
  }
  openModal('rule-modal');
}

async function importRuleProviderQuick(providerId) {
  const target = document.getElementById('r-target').value || '';
  try {
    const res = await api('router_rule_import_provider', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({provider_id: providerId, target: providerId === 'reject' ? 'block' : target})
    });
    closeModal('rule-modal');
    toast(`Pack "${providerId}" importado` + (res.reloaded ? ' y Gateway recargado' : ''));
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function addRulePreset(patterns, name) {
  const pEl = document.getElementById('r-patterns');
  const nEl = document.getElementById('r-name');
  pEl.value = pEl.value.trim() ? pEl.value.trim() + ', ' + patterns : patterns;
  if (!nEl.value.trim()) nEl.value = name;
}

async function saveRuleForm(ev) {
  ev.preventDefault();
  const btn = document.getElementById('save-rule-btn');
  btn.disabled = true;
  try {
    const res = await api('router_rule_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        id: document.getElementById('r-id').value,
        name: document.getElementById('r-name').value,
        match_type: document.getElementById('r-match-type').value,
        patterns: document.getElementById('r-patterns').value,
        target: document.getElementById('r-target').value,
        enabled: document.getElementById('r-enabled').checked,
      })
    });
    closeModal('rule-modal');
    toast(res.reloaded ? 'Regla guardada y Gateway recargado' : 'Regla guardada');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function toggleRule(id, enabled) {
  try {
    const res = await api('router_rule_toggle', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, enabled})
    });
    toast(enabled ? 'Regla activada' : 'Regla desactivada');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function moveRule(id, dir) {
  try {
    await api('router_rule_move', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, dir})
    });
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function deleteRule(id, name) {
  if (!confirm(`¿Eliminar la regla "${name}"?`)) return;
  try {
    await api('router_rule_delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id})
    });
    toast('Regla eliminada');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

async function refreshNetwork() {
  try {
    const data = await api('router_network&limit=150');
    networkCache = data;
    if (document.getElementById('tab-net-count')) document.getElementById('tab-net-count').textContent = data.total || 0;
    renderNetwork();
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function selectNetworkServer(target) {
  const sel = document.getElementById('net-filter-server');
  sel.value = sel.value === target ? '' : target;
  renderNetwork();
}

function renderNetwork() {
  const events = networkCache.events || [];
  const byServer = networkCache.by_server || [];
  const byRule = networkCache.by_rule || {};

  const sSel = document.getElementById('net-filter-server');
  const prevServer = sSel.value;
  if (document.activeElement !== sSel) {
    sSel.innerHTML = `<option value="">Todos los servidores (${events.length})</option>` +
      byServer.map(s => `<option value="${esc(s.target)}"${prevServer === s.target ? ' selected' : ''}>${esc(s.name)} (${s.count})</option>`).join('');
  }

  const rSel = document.getElementById('net-filter-rule');
  const prevRule = rSel.value;
  if (document.activeElement !== rSel) {
    rSel.innerHTML = `<option value="">Todas las reglas</option>` +
      Object.entries(byRule).map(([rn, cnt]) => `<option value="${esc(rn)}"${prevRule === rn ? ' selected' : ''}>${esc(rn)} (${cnt})</option>`).join('');
  }

  document.getElementById('net-summary').innerHTML = byServer.map(s => `
    <button type="button" class="net-chip ${sSel.value === s.target ? 'active' : ''}" onclick="selectNetworkServer('${esc(s.target)}')">
      <span>${esc(s.name)}</span>
      <b>${s.count}</b>
    </button>
  `).join('');

  const q = (document.getElementById('net-search').value || '').trim().toLowerCase();
  const fServer = sSel.value;
  const fRule = rSel.value;

  const filtered = events.filter(ev => {
    if (fServer && ev.target !== fServer) return false;
    if (fRule && ev.rule_name !== fRule) return false;
    if (q && !ev.host.toLowerCase().includes(q) && !ev.server_name.toLowerCase().includes(q) && !ev.rule_name.toLowerCase().includes(q)) return false;
    return true;
  });
  filteredNetworkCache = filtered;

  const tbody = document.getElementById('net-tbody');
  if (!filtered.length) {
    const emptyMsg = networkPaused && !events.length
      ? 'Monitoreo en pausa. Pulsa <b>▶ Iniciar limpio</b> para comenzar a capturar tráfico.'
      : `Sin peticiones registradas${events.length ? ' para ese filtro' : '. Inicia el OpenClash Gateway y navega para ver tráfico en vivo'}.`;
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:32px; color:var(--muted);">${emptyMsg}</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map((ev, idx) => {
    const srvCls = ev.target === 'direct' ? 'direct' : (ev.target === 'block' ? 'block' : '');
    const ruleStyle = ev.rule_type === 'global' ? 'color:var(--muted);' : (ev.rule_type === 'prev' ? 'color:var(--amber);' : 'color:var(--accent);');
    return `
      <tr onclick="openNetDetailModal(${idx})">
        <td class="mono" style="white-space:nowrap; font-size:0.71rem; color:var(--muted);">${esc(ev.time)}</td>
        <td><span class="proto-tag">${esc(ev.proto)}</span></td>
        <td>
          <div class="net-host-wrap" title="${esc(ev.host)}:${ev.port} (clic para ver detalles)">
            <span class="net-host">${esc(ev.host)}</span><span class="net-port">:${ev.port}</span>
          </div>
        </td>
        <td class="net-rule-cell" style="${ruleStyle}" title="${esc(ev.rule_name)}">${esc(ev.rule_name)}</td>
        <td><span class="target-pill ${srvCls}" title="${esc(ev.server_name)}">${esc(ev.server_name)}</span></td>
        <td style="text-align:right; white-space:nowrap;">
          <button class="btn btn-sm" onclick="event.stopPropagation(); quickRuleFromDomain('${esc(ev.host)}')" title="Crear regla para ${esc(ev.host)}">+ Regla</button>
        </td>
      </tr>
    `;
  }).join('');
}

function openNetDetailModal(idx) {
  const ev = filteredNetworkCache[idx];
  if (!ev) return;

  const tun = tunnelsCache.find(t => t.id === ev.target);
  const matchedRule = (routerCache && Array.isArray(routerCache.rules))
    ? routerCache.rules.find(r => r.name === ev.rule_name && r.target === ev.target)
    : null;

  const serverObj = {
    id: ev.target,
    name: ev.server_name,
  };
  if (tun) {
    const isXray = (tun.type || 'ssh') === 'xray';
    serverObj.type = tun.type || 'ssh';
    serverObj.listen = `socks5://${tun.listen_host}:${tun.listen_port}`;
    serverObj.remote = isXray ? (tun.remote_label || (tun.proto || 'xray').toUpperCase()) : `${tun.ssh_user}@${tun.ssh_host}:${tun.ssh_port}`;
    serverObj.status = (tun.runtime && tun.runtime.status) || 'unknown';
  }

  const ruleObj = matchedRule ? {
    id: matchedRule.id,
    name: matchedRule.name,
    enabled: !!matchedRule.enabled,
    match_type: matchedRule.match_type,
    patterns: matchedRule.patterns || [],
    target: matchedRule.target,
  } : {
    name: ev.rule_name,
    type: ev.rule_type,
    enabled: ev.rule_type === 'global',
    target: ev.target,
  };

  const jsonObj = {
    connection: {
      datetime: ev.datetime,
      protocol: ev.proto,
      host: ev.host,
      port: ev.port,
      destination: `${ev.host}:${ev.port}`,
      client_socket: ev.client,
    },
    active_rule: ruleObj,
    server: serverObj,
    gateway: routerCache ? {
      socks5: `socks5://${routerCache.listen_host}:${routerCache.socks_port}`,
      http: parseInt(routerCache.http_port || 0, 10) > 0 ? `http://${routerCache.listen_host}:${routerCache.http_port}` : null,
      global_target: routerCache.global_target || 'direct',
    } : null,
  };

  document.getElementById('net-detail-body').innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
      <span class="mono" style="font-size:0.84rem; color:var(--accent);">${esc(ev.host)}:${ev.port}</span>
      <span class="target-pill ${ev.target === 'direct' ? 'direct' : (ev.target === 'block' ? 'block' : '')}">${esc(ev.server_name)}</span>
    </div>
    <pre class="codebox" id="net-detail-json" style="max-height:340px; margin:4px 0 0;">${esc(JSON.stringify(jsonObj, null, 2))}</pre>
  `;

  const testUrl = (ev.port === 443 ? 'https://' : 'http://') + ev.host;
  document.getElementById('net-detail-ftr').innerHTML = `
    <button type="button" class="btn" onclick="copyText('net-detail-json')">Copiar JSON</button>
    <button type="button" class="btn" onclick="copyRaw('${esc(ev.host)}')">Copiar dominio</button>
    <button type="button" class="btn" onclick="closeModal('net-detail-modal'); openTestUrlFromNet('${esc(testUrl)}')">Probar por Gateway</button>
    <button type="button" class="btn btn-primary" onclick="closeModal('net-detail-modal'); quickRuleFromDomain('${esc(ev.host)}')">+ Crear regla</button>
  `;
  openModal('net-detail-modal');
}

function openTestUrlFromNet(url) {
  openTestModal('__router__');
  document.getElementById('test-url').value = url;
}

function quickRuleFromDomain(host) {
  openRuleModal();
  document.getElementById('r-name').value = host;
  document.getElementById('r-patterns').value = host;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    document.getElementById('r-match-type').value = 'ip';
  }
}

function updateNetPauseUi() {
  const btn = document.getElementById('net-pause-btn');
  const dot = document.getElementById('net-tab-dot');
  const ref = document.getElementById('net-refresh-btn');
  if (btn) {
    btn.textContent = networkPaused ? '▶ Iniciar limpio' : '⏸ Pausar';
    btn.className = 'btn btn-sm ' + (networkPaused ? 'btn-toggle-start' : 'btn-toggle-stop');
    btn.title = networkPaused ? 'Limpiar historial y reanudar monitoreo' : 'Pausar monitoreo Network';
  }
  if (dot) {
    dot.className = 'dot ' + (networkPaused ? 'dot-stopped' : 'dot-running');
  }
  if (ref) {
    ref.disabled = networkPaused;
  }
}

async function toggleNetworkPause() {
  if (!networkPaused) {
    networkPaused = true;
        toast('Monitoreo Network pausado');
    return;
  }
  const btn = document.getElementById('net-pause-btn');
  if (btn) btn.disabled = true;
  try {
    await api('router_network_clear', {method: 'POST'});
    networkCache = {events: [], total: 0, by_server: [], by_rule: {}};
    if (document.getElementById('tab-net-count')) document.getElementById('tab-net-count').textContent = '0';
    networkPaused = false;
        renderNetwork();
    await refreshNetwork();
    toast('Monitoreo Network iniciado en limpio');
  } catch (e) {
    toast('Error: ' + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function clearNetworkLogs() {
  if (!confirm('¿Limpiar el historial de peticiones Network?')) return;
  try {
    await api('router_network_clear', {method: 'POST'});
    networkCache = {events: [], total: 0, by_server: [], by_rule: {}};
    if (document.getElementById('tab-net-count')) document.getElementById('tab-net-count').textContent = '0';
    renderNetwork();
    toast('Historial Network limpiado');
    if (!networkPaused) {
      await refreshNetwork();
    }
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

switchView(currentView);
refreshList();
setInterval(refreshList, 3000);
</script>
</body>
</html>
