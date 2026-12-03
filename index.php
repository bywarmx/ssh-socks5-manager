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
            $router['desktop_sync'] = getDesktopSyncRuntime();
            echo json_encode(['ok' => true, 'tunnels' => $out, 'router' => $router]);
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
            $xrayChanged = (
                $prev['listen_host'] !== $cfg['listen_host'] ||
                (int) $prev['socks_port'] !== (int) $cfg['socks_port'] ||
                (int) $prev['http_port'] !== (int) $cfg['http_port'] ||
                $prev['global_target'] !== $cfg['global_target']
            );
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
<title>SSH SOCKS5 Manager</title>
<style>
  :root {
    --bg: #0b1120;
    --surface: rgba(17, 24, 39, 0.86);
    --surface-solid: #111827;
    --surface-hover: #1e293b;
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
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
    background: radial-gradient(circle at top right, #172554 0%, var(--bg) 50%);
    color: var(--text);
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }
  .container { max-width: 900px; margin: 0 auto; padding: 36px 20px 72px; }
  .header {
    display: flex; flex-wrap: wrap; gap: 14px;
    align-items: center; justify-content: space-between;
    margin-bottom: 24px;
    padding-bottom: 18px;
    border-bottom: 1px solid rgba(56, 189, 248, 0.14);
  }
  .title-wrap { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
  .title-wrap h1 { margin: 0; font-size: 1.25rem; font-weight: 700; letter-spacing: -0.02em; }
  .summary-pill {
    font-size: 0.8rem; color: var(--muted);
    display: inline-flex; align-items: center; gap: 8px;
  }
  .summary-pill b { color: var(--accent); font-weight: 600; }

  .btn {
    border: 1px solid var(--border);
    background: transparent;
    color: var(--subtle);
    height: 32px;
    padding: 0 12px;
    border-radius: 8px;
    font-size: 0.8rem;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    transition: background .14s ease, color .14s ease, border-color .14s ease;
  }
  .btn:hover { background: var(--surface-hover); color: var(--text); border-color: var(--border-strong); }
  .btn:disabled { opacity: .35; cursor: not-allowed; }
  .btn-primary { background: var(--accent); color: #082f49; border-color: transparent; font-weight: 600; }
  .btn-primary:hover { background: var(--accent-hover); color: #082f49; border-color: transparent; }
  .btn-sm { height: 28px; padding: 0 11px; font-size: 0.76rem; }
  .btn-icon {
    width: 28px; height: 28px; padding: 0;
    border-color: transparent; background: transparent; color: var(--muted);
  }
  .btn-icon:hover { background: var(--surface-hover); color: var(--accent); border-color: var(--border); }
  .btn-icon.danger:hover { color: #f87171; border-color: rgba(239,68,68,.35); background: rgba(239,68,68,.1); }
  .btn-toggle-start { color: #4ade80; border-color: rgba(34,197,94,.28); background: rgba(34,197,94,.08); }
  .btn-toggle-start:hover { background: rgba(34,197,94,.16); border-color: rgba(34,197,94,.5); color: #86efac; }
  .btn-toggle-stop { color: var(--subtle); border-color: var(--border); background: transparent; }
  .btn-toggle-stop:hover { color: #f87171; border-color: rgba(239,68,68,.38); background: rgba(239,68,68,.1); }

  .grid { display: flex; flex-direction: column; gap: 12px; }
  .tunnel-card {
    background: var(--surface);
    backdrop-filter: blur(8px);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 15px 18px;
    transition: border-color .15s ease, box-shadow .15s ease;
  }
  .tunnel-card:hover { border-color: var(--border-strong); box-shadow: 0 8px 28px rgba(2, 6, 23, 0.35); }
  .tunnel-top {
    display: flex; flex-wrap: wrap; gap: 12px;
    align-items: center; justify-content: space-between;
  }
  .tunnel-info { min-width: 0; flex: 1; }
  .tunnel-name {
    font-size: 0.96rem; font-weight: 600; letter-spacing: -0.01em;
    display: flex; align-items: center; gap: 9px; flex-wrap: wrap;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .dot-running { background: var(--green); box-shadow: 0 0 8px var(--green); }
  .dot-connecting { background: var(--amber); box-shadow: 0 0 8px var(--amber); }
  .dot-stopped { background: #475569; }

  .uri-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.75rem; font-weight: 500;
    color: var(--accent); background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.22);
    padding: 2px 8px; border-radius: 6px;
    cursor: pointer; transition: .14s ease;
  }
  .uri-chip:hover { color: #bae6fd; border-color: rgba(56, 189, 248, 0.45); background: rgba(56, 189, 248, 0.14); }
  .uptime-tag { font-size: 0.72rem; color: var(--muted); font-weight: 400; }

  .tunnel-meta {
    display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
    font-size: 0.78rem; color: var(--muted);
    margin-top: 6px; padding-left: 17px;
  }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--subtle); }
  .sep { color: #334155; }
  .actions { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
  .last-log {
    margin-top: 10px; padding-top: 8px; padding-left: 17px;
    border-top: 1px solid rgba(39, 53, 73, 0.6);
    font-size: 0.73rem; color: #64748b;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .empty {
    text-align: center; padding: 48px 20px;
    border: 1px dashed var(--border); border-radius: var(--radius);
    color: var(--muted); font-size: 0.86rem;
  }

  /* Modals */
  .backdrop {
    position: fixed; inset: 0; background: rgba(2, 6, 23, 0.78);
    backdrop-filter: blur(5px);
    display: none; align-items: center; justify-content: center;
    padding: 18px; z-index: 50;
  }
  .backdrop.open { display: flex; }
  .modal {
    background: var(--surface-solid); border: 1px solid var(--border);
    border-radius: 14px; width: 100%; max-width: 560px;
    max-height: 90vh; overflow-y: auto;
    padding: 22px; box-shadow: 0 25px 60px rgba(0,0,0,.6);
  }
  .modal-hdr { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; }
  .modal-hdr h2 { margin: 0; font-size: 1.05rem; font-weight: 600; }
  .close-btn {
    background: none; border: none; color: var(--muted);
    font-size: 1.25rem; cursor: pointer; line-height: 1; padding: 4px;
  }
  .close-btn:hover { color: var(--text); }
  .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .full { grid-column: 1 / -1; }
  label { display: block; font-size: 0.76rem; color: var(--muted); margin-bottom: 5px; }
  input[type="text"], input[type="number"], input[type="password"], textarea {
    width: 100%; background: #090d16; border: 1px solid var(--border);
    color: var(--text); border-radius: 8px; padding: 8px 10px;
    font-size: 0.86rem; outline: none; transition: border-color .14s;
  }
  input:focus, textarea:focus { border-color: var(--accent); }
  .preset-row { display: flex; gap: 6px; margin-top: 6px; flex-wrap: wrap; }
  .preset {
    font-size: 0.71rem; padding: 2px 7px; border-radius: 5px;
    background: var(--surface-hover); border: 1px solid var(--border); color: var(--muted); cursor: pointer;
  }
  .preset:hover { color: var(--text); border-color: var(--accent); }
  .check-row { display: flex; align-items: center; gap: 8px; padding-top: 4px; }
  .check-row label { margin: 0; color: var(--subtle); font-size: 0.8rem; cursor: pointer; }
  .modal-ftr { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
  pre.codebox {
    background: #070b14; border: 1px solid var(--border);
    border-radius: 8px; padding: 12px; font-size: 0.78rem;
    overflow-x: auto; max-height: 260px; color: var(--subtle);
    margin: 6px 0 14px; line-height: 1.45;
  }
  .toast {
    position: fixed; bottom: 20px; right: 20px; z-index: 100;
    background: var(--surface-hover); border: 1px solid var(--border-strong);
    color: var(--text); padding: 10px 15px; border-radius: 10px;
    font-size: 0.82rem; box-shadow: 0 10px 30px rgba(0,0,0,.45);
    display: none;
  }
  .toast.show { display: block; }
  .proto-tag {
    font-size: 0.68rem; font-weight: 600; letter-spacing: .04em; text-transform: uppercase;
    padding: 1px 6px; border-radius: 5px;
    background: rgba(148, 163, 184, 0.1); border: 1px solid var(--border); color: var(--muted);
  }
  .seg-tabs {
    display: inline-flex; background: #090d16; border: 1px solid var(--border);
    border-radius: 8px; padding: 3px; gap: 3px; margin-bottom: 14px;
  }
  .seg-tab {
    border: none; background: transparent; color: var(--muted);
    padding: 6px 12px; border-radius: 6px; font-size: 0.78rem; font-weight: 600; cursor: pointer;
    transition: .14s ease;
  }
  .seg-tab.active { background: var(--surface-hover); color: var(--accent); }
  .input-wrap { position: relative; display: flex; align-items: center; }
  .input-wrap input { padding-right: 36px; }
  .input-eye {
    position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
    background: none; border: none; color: var(--muted); cursor: pointer;
    padding: 4px; display: inline-flex; align-items: center; justify-content: center;
    border-radius: 6px;
  }
  .input-eye:hover { color: var(--accent); background: rgba(56,189,248,.08); }
  .login-wrap {
    min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
  }
  .login-card {
    width: 100%; max-width: 380px;
    background: var(--surface); backdrop-filter: blur(10px);
    border: 1px solid var(--border); border-radius: 14px;
    padding: 26px 24px; box-shadow: 0 25px 60px rgba(0,0,0,.55);
  }
  .login-card h1 { margin: 0 0 6px; font-size: 1.2rem; font-weight: 700; letter-spacing: -0.02em; }
  .login-sub { margin: 0 0 18px; font-size: 0.82rem; color: var(--muted); }
  .login-err {
    display: none; margin-top: 10px; padding: 8px 10px; border-radius: 8px;
    background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.35);
    color: #fca5a5; font-size: 0.8rem;
  }
  .login-hint { margin-top: 12px; font-size: 0.76rem; color: var(--muted); text-align: center; }
  select {
    width: 100%; background: #090d16; border: 1px solid var(--border);
    color: var(--text); border-radius: 8px; padding: 8px 10px;
    font-size: 0.85rem; outline: none; transition: border-color .14s;
  }
  select:focus { border-color: var(--accent); }
  .view-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    margin-bottom: 18px;
  }
  .beta-pill {
    font-size: 0.62rem; font-weight: 700; letter-spacing: .06em; text-transform: uppercase;
    padding: 1px 6px; border-radius: 999px;
    background: rgba(245, 158, 11, 0.14); border: 1px solid rgba(245, 158, 11, 0.4); color: #fbbf24;
  }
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
    font-size: 0.74rem; font-weight: 600; padding: 2px 8px; border-radius: 6px;
    background: rgba(34, 197, 94, 0.1); border: 1px solid rgba(34, 197, 94, 0.3); color: #86efac;
  }
  .target-pill.warn {
    background: rgba(245, 158, 11, 0.12); border-color: rgba(245, 158, 11, 0.35); color: #fcd34d;
  }
  .target-pill.direct {
    background: rgba(148, 163, 184, 0.12); border-color: var(--border); color: var(--subtle);
  }
  .target-pill.block {
    background: rgba(239, 68, 68, 0.12); border-color: rgba(239, 68, 68, 0.35); color: #fca5a5;
  }
  .switch {
    position: relative; display: inline-block; width: 38px; height: 22px; flex-shrink: 0; margin-top: 2px;
  }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; cursor: pointer; inset: 0;
    background: #1e293b; border: 1px solid var(--border-strong);
    transition: .18s; border-radius: 999px;
  }
  .slider:before {
    position: absolute; content: ""; height: 14px; width: 14px; left: 3px; top: 3px;
    background: #94a3b8; transition: .18s; border-radius: 50%;
  }
  .switch input:checked + .slider { background: rgba(56, 189, 248, 0.25); border-color: var(--accent); }
  .switch input:checked + .slider:before { transform: translateX(16px); background: var(--accent); }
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
    <h1>SOCKS5 Manager</h1>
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
      <h1>SOCKS5 Manager</h1>
      <span class="summary-pill">
        <span><b id="stat-running">0</b> activos</span>
        <span class="sep">·</span>
        <span><b id="stat-total">0</b> total</span>
        <span id="stat-stopped" style="display:none">0</span>
      </span>
    </div>
    <div style="display:flex; gap:6px; align-items:center;">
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
    <div class="seg-tabs" style="margin-bottom:0;">
      <button type="button" class="seg-tab active" id="vtab-servers" onclick="switchView('servers')">Servidores (<span id="tab-srv-count">0</span>)</button>
      <button type="button" class="seg-tab" id="vtab-openclash" onclick="switchView('openclash')" style="display:inline-flex;align-items:center;gap:7px;">
        <span class="dot dot-stopped" id="oc-tab-dot"></span>
        <span>OpenClash · Reglas</span>
        <span class="beta-pill">Beta</span>
      </button>
    </div>
    <span class="summary-pill" id="oc-mini-pill" style="display:none;">
      <span>Gateway:</span>
      <button class="uri-chip" id="oc-mini-chip" onclick="copyRaw(this.dataset.uri)" data-uri=""></button>
    </span>
  </div>

  <div id="view-servers">
    <div class="grid" id="tunnel-list"></div>
  </div>

  <div id="view-openclash" style="display:none;">
    <div class="oc-card" id="oc-gateway-card"></div>

    <div class="oc-card">
      <div class="global-row">
        <div>
          <div class="tunnel-name">
            <span>Regla Global (demás sitios)</span>
            <span class="proto-tag">Fallback</span>
          </div>
          <div class="oc-sub">Todo sitio o IP que no coincida con ninguna regla activa saldrá globalmente por este destino.</div>
        </div>
        <div>
          <select id="oc-global-select" onchange="saveGlobalTarget()"></select>
        </div>
      </div>
    </div>

    <div style="display:flex; align-items:center; justify-content:space-between; margin: 18px 0 10px; gap:10px; flex-wrap:wrap;">
      <div class="title-wrap">
        <span style="font-size:0.95rem; font-weight:600;">Reglas por sitio (con Switch)</span>
        <span class="summary-pill">Se evalúan de arriba hacia abajo</span>
      </div>
      <button class="btn btn-primary btn-sm" onclick="openRuleModal()">+ Nueva Regla</button>
    </div>
    <div class="grid" id="oc-rules-list"></div>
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
        <button type="button" class="seg-tab" id="tab-xray" onclick="setTunnelType('xray')">VLESS · Trojan · VMess</button>
      </div>
      <div class="form-grid">
        <div class="full">
          <label>Nombre descriptivo</label>
          <input type="text" id="f-name" placeholder="Ej. Nodo Singapore 1">
        </div>

        <div class="full" id="xray-fields" style="display:none;">
          <label>Enlace URI (vless://, trojan:// o vmess://) <span id="uri-hint" style="color:var(--muted)">*</span></label>
          <textarea id="f-uri" rows="3" placeholder="vless://uuid@ip:443?security=tls&sni=...#Nombre" oninput="onUriInput()"></textarea>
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
          </select>
        </div>
        <div>
          <label>Servidor destino *</label>
          <select id="r-target"></select>
        </div>
        <div class="full">
          <label>Sitios / dominios / IPs (separados por coma o línea) *</label>
          <textarea id="r-patterns" rows="3" required placeholder="youtube.com, youtu.be, googlevideo.com"></textarea>
          <div class="preset-row">
            <span class="preset" onclick="addRulePreset('youtube.com, youtu.be, googlevideo.com', 'YouTube')">+ YouTube</span>
            <span class="preset" onclick="addRulePreset('netflix.com, nflxvideo.net, nflximg.net', 'Netflix')">+ Netflix</span>
            <span class="preset" onclick="addRulePreset('api.ipify.org, ifconfig.me, ipinfo.io', 'Test IP')">+ Test IP</span>
            <span class="preset" onclick="addRulePreset('tiktok.com, tiktokcdn.com, musical.ly', 'TikTok')">+ TikTok</span>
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

<div class="toast" id="toast"></div>

<script>
let tunnelsCache = [];
let routerCache = null;
let currentView = localStorage.getItem('socks_mgr_view') || 'servers';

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
    renderTunnels(data.tunnels);
    if (routerCache) {
      renderOpenClash(routerCache);
    }
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function switchView(view) {
  currentView = view === 'openclash' ? 'openclash' : 'servers';
  localStorage.setItem('socks_mgr_view', currentView);
  document.getElementById('vtab-servers').classList.toggle('active', currentView === 'servers');
  document.getElementById('vtab-openclash').classList.toggle('active', currentView === 'openclash');
  document.getElementById('view-servers').style.display = currentView === 'servers' ? 'block' : 'none';
  document.getElementById('view-openclash').style.display = currentView === 'openclash' ? 'block' : 'none';
}

function targetInfo(target) {
  if (target === 'direct') return {label: 'Directo (sin proxy)', cls: 'direct', active: true};
  if (target === 'block')  return {label: 'Bloquear tráfico', cls: 'block', active: true};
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
  for (const t of tunnelsCache) {
    const st = t.runtime && t.runtime.status === 'running' ? '●' : '○';
    const sel = selectedValue === t.id ? ' selected' : '';
    opts.push(`<option value="${esc(t.id)}"${sel}>${st} ${esc(t.name)} (:${t.listen_port})</option>`);
  }
  return opts.join('');
}

function renderOpenClash(r) {
  const rt = r.runtime || {};
  const ds = r.desktop_sync || {};
  const st = rt.status || 'stopped';
  const dotCls = st === 'running' ? 'dot-running' : (st === 'connecting' ? 'dot-connecting' : 'dot-stopped');
  const stLabel = st === 'running' ? 'Activo' : (st === 'connecting' ? 'Iniciando...' : 'Detenido');
  const isBusy = st !== 'stopped';
  const socksUri = `socks5://${r.listen_host}:${r.socks_port}`;
  const httpPort = parseInt(r.http_port || 0, 10);
  const httpUri = httpPort > 0 ? `http://${r.listen_host}:${httpPort}` : '';
  const autoSys = r.auto_system_proxy !== false;
  const dsText = ds.alive
    ? (ds.mode === 'manual' ? `Sistema sincronizado (${ds.socks || socksUri})` : 'Sistema en directo (none)')
    : 'Daemon Desktop Sync inactivo';
  const dsCls = ds.alive && ds.mode === 'manual' ? 'target-pill' : (ds.alive ? 'target-pill direct' : 'target-pill warn');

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

  document.getElementById('oc-gateway-card').innerHTML = `
    <div class="oc-hdr">
      <div>
        <div class="tunnel-name">
          <span class="dot ${dotCls}" title="${stLabel}"></span>
          <span>OpenClash Gateway</span>
          <span class="beta-pill">Beta</span>
          <button class="uri-chip" onclick="copyRaw('${esc(socksUri)}')" title="Copiar ${esc(socksUri)}">
            <span>${esc(socksUri)}</span>
          </button>
          ${httpUri ? `<button class="uri-chip" onclick="copyRaw('${esc(httpUri)}')" title="Copiar ${esc(httpUri)}"><span>${esc(httpUri)}</span></button>` : ''}
          ${rt.uptime ? `<span class="uptime-tag">${esc(rt.uptime)}</span>` : ''}
        </div>
        <div class="oc-sub">
          Estado: <b>${stLabel}</b>
          ${rt.proc_pid ? `<span class="sep"> · </span>PID <span class="mono">${rt.proc_pid}</span>` : ''}
          <span class="sep"> · </span><span>${(r.rules || []).filter(x => x.enabled).length}/${(r.rules || []).length} reglas activas</span>
        </div>
      </div>
      <div class="actions">
        ${isBusy
          ? `<button class="btn btn-sm btn-toggle-stop" onclick="doRouterAction('stop')">Detener</button>
             <button class="btn btn-icon" onclick="doRouterAction('restart')" title="Reiniciar Gateway">
               <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
             </button>`
          : `<button class="btn btn-sm btn-toggle-start" onclick="doRouterAction('start')">Iniciar Gateway</button>`
        }
        <button class="btn btn-icon" onclick="openTestModal('__router__')" ${rt.socks_open ? '' : 'disabled'} title="Probar regla + cURL">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
        </button>
        <button class="btn btn-icon" onclick="openRouterPortsModal()" title="Configurar puertos">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
        </button>
        <button class="btn btn-icon" onclick="openLogsModal('__router__')" title="Logs del Gateway">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>
        </button>
      </div>
    </div>
    <div style="margin-top:12px; padding-top:10px; border-top:1px solid rgba(39,53,73,.6); display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;">
      <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
        <label class="switch" style="margin-top:0;">
          <input type="checkbox" ${autoSys ? 'checked' : ''} onchange="saveAutoSystemProxy(this.checked)">
          <span class="slider"></span>
        </label>
        <span style="font-size:0.8rem; color:var(--subtle);">Auto-aplicar proxy al navegador/sistema al iniciar</span>
      </div>
      <span class="${dsCls}">${esc(dsText)}</span>
    </div>
    ${rt.last_log ? `<div class="last-log mono" style="padding-left:0;">${esc(rt.last_log)}</div>` : ''}
  `;

  const gSel = document.getElementById('oc-global-select');
  if (document.activeElement !== gSel) {
    gSel.innerHTML = buildTargetOptionsHtml(r.global_target || 'direct');
  }

  const rulesWrap = document.getElementById('oc-rules-list');
  const rules = r.rules || [];
  if (!rules.length) {
    rulesWrap.innerHTML = `<div class="empty">Sin reglas específicas todavía. Pulsa <b>+ Nueva Regla</b> para enviar sitios concretos por un servidor en especial; el resto usará la <b>Regla Global</b>.</div>`;
    return;
  }

  const mtLabels = {domain: 'DOMINIO', full: 'EXACTO', keyword: 'KEYWORD', ip: 'IP/CIDR'};
  rulesWrap.innerHTML = rules.map((rule, idx) => {
    const ti = targetInfo(rule.target);
    const mt = mtLabels[rule.match_type] || 'DOMINIO';
    const pats = (rule.patterns || []).map(p => `<span class="pat-chip">${esc(p)}</span>`).join('');
    return `
      <div class="rule-card ${rule.enabled ? '' : 'disabled'}">
        <div class="rule-left">
          <label class="switch" title="${rule.enabled ? 'Regla activa' : 'Regla apagada'}">
            <input type="checkbox" ${rule.enabled ? 'checked' : ''} onchange="toggleRule('${esc(rule.id)}', this.checked)">
            <span class="slider"></span>
          </label>
          <div style="min-width:0; flex:1;">
            <div class="rule-title">
              <span>${esc(rule.name)}</span>
              <span class="proto-tag">${esc(mt)}</span>
              <span class="target-pill ${ti.cls}">→ ${esc(ti.label)}</span>
            </div>
            <div class="rule-patterns">${pats}</div>
          </div>
        </div>
        <div class="actions">
          <button class="btn btn-icon" onclick="moveRule('${esc(rule.id)}','up')" ${idx === 0 ? 'disabled' : ''} title="Subir prioridad">↑</button>
          <button class="btn btn-icon" onclick="moveRule('${esc(rule.id)}','down')" ${idx === rules.length - 1 ? 'disabled' : ''} title="Bajar prioridad">↓</button>
          <button class="btn btn-icon" onclick="openRuleModal('${esc(rule.id)}')" title="Editar regla">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
          </button>
          <button class="btn btn-icon danger" onclick="deleteRule('${esc(rule.id)}','${esc(rule.name)}')" title="Eliminar regla">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>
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

function openModal(id) { document.getElementById(id).classList.add('open'); }
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

function setTunnelType(type, isEdit = false) {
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
  document.getElementById('f-uri').required = isXray && !isEdit;
}

function onUriInput() {
  const uri = document.getElementById('f-uri').value.trim();
  const nameInput = document.getElementById('f-name');
  if (!nameInput.value && uri.includes('#')) {
    try {
      nameInput.value = decodeURIComponent(uri.split('#').pop());
    } catch (_) {}
  }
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
      payload.uri = document.getElementById('f-uri').value;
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

async function saveGlobalTarget() {
  if (!routerCache) return;
  const target = document.getElementById('oc-global-select').value;
  try {
    const res = await api('router_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        listen_host: routerCache.listen_host,
        socks_port: routerCache.socks_port,
        http_port: routerCache.http_port,
        global_target: target,
        auto_system_proxy: routerCache.auto_system_proxy !== false,
      })
    });
    toast(res.reloaded ? 'Regla Global aplicada y recargada' : 'Regla Global guardada');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
  }
}

async function saveAutoSystemProxy(enabled) {
  if (!routerCache) return;
  try {
    await api('router_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        listen_host: routerCache.listen_host,
        socks_port: routerCache.socks_port,
        http_port: routerCache.http_port,
        global_target: routerCache.global_target || 'direct',
        auto_system_proxy: !!enabled,
      })
    });
    toast(enabled ? 'Auto-proxy del sistema activado' : 'Auto-proxy del sistema desactivado');
    await refreshList();
  } catch (e) {
    toast('Error: ' + e.message);
    await refreshList();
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
    const res = await api('router_save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        listen_host: document.getElementById('rp-host').value,
        socks_port: parseInt(document.getElementById('rp-socks').value, 10),
        http_port: parseInt(document.getElementById('rp-http').value, 10),
        global_target: routerCache.global_target || 'direct',
        auto_system_proxy: routerCache.auto_system_proxy !== false,
      })
    });
    closeModal('router-ports-modal');
    toast(res.reloaded ? 'Puertos actualizados y Gateway recargado' : 'Puertos guardados');
    await refreshList();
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
  if (ruleId && routerCache) {
    const r = (routerCache.rules || []).find(x => x.id === ruleId);
    if (!r) return;
    document.getElementById('rule-modal-title').textContent = 'Editar Regla: ' + r.name;
    document.getElementById('r-name').value = r.name || '';
    document.getElementById('r-match-type').value = r.match_type || 'domain';
    document.getElementById('r-patterns').value = (r.patterns || []).join(', ');
    document.getElementById('r-enabled').checked = !!r.enabled;
    sel.innerHTML = buildTargetOptionsHtml(r.target || 'direct');
  } else {
    document.getElementById('rule-modal-title').textContent = 'Nueva Regla de Enrutamiento';
    document.getElementById('r-match-type').value = 'domain';
    document.getElementById('r-enabled').checked = true;
    const defaultTun = tunnelsCache.length ? tunnelsCache[0].id : 'direct';
    sel.innerHTML = buildTargetOptionsHtml(defaultTun);
  }
  openModal('rule-modal');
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

switchView(currentView);
refreshList();
setInterval(refreshList, 3000);
</script>
</body>
</html>
