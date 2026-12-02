<?php

require __DIR__ . '/lib.php';

// --- API JSON ---
if (isset($_GET['api'])) {
    header('Content-Type: application/json; charset=utf-8');
    $api = $_GET['api'];

    try {
        if ($api === 'list') {
            $tunnels = loadTunnels();
            $out = [];
            foreach ($tunnels as $t) {
                $rt = getTunnelRuntime($t);
                unset($t['ssh_pass']);
                $t['runtime'] = $rt;
                $out[] = $t;
            }
            echo json_encode(['ok' => true, 'tunnels' => $out]);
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
                $needsRestart = (
                    $prev['ssh_host'] !== $saved['ssh_host'] ||
                    (int) $prev['ssh_port'] !== (int) $saved['ssh_port'] ||
                    $prev['ssh_user'] !== $saved['ssh_user'] ||
                    $prev['ssh_pass'] !== $saved['ssh_pass'] ||
                    $prev['listen_host'] !== $saved['listen_host'] ||
                    (int) $prev['listen_port'] !== (int) $saved['listen_port']
                );
                if ($needsRestart) {
                    startTunnel($saved['id']);
                }
            }
            unset($saved['ssh_pass']);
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
            if ($id === '' || !findTunnel($id)) {
                throw new RuntimeException('Túnel no encontrado');
            }
            echo json_encode(['ok' => true, 'lines' => readTunnelLogs($id)]);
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
  @media (max-width: 640px) {
    .form-grid { grid-template-columns: 1fr; }
    .tunnel-top { flex-direction: column; align-items: stretch; }
    .actions { justify-content: flex-start; padding-left: 16px; }
  }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="title-wrap">
      <h1>SSH SOCKS5</h1>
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
      <button class="btn btn-primary btn-sm" onclick="openFormModal()">+ Nuevo</button>
    </div>
  </div>

  <div class="grid" id="tunnel-list"></div>
</div>

<!-- Modal Crear/Editar -->
<div class="backdrop" id="form-modal">
  <div class="modal">
    <div class="modal-hdr">
      <h2 id="form-title">Nuevo Túnel SSH SOCKS5</h2>
      <button class="close-btn" onclick="closeModal('form-modal')">&times;</button>
    </div>
    <form id="tunnel-form" onsubmit="saveTunnel(event)">
      <input type="hidden" id="f-id">
      <div class="form-grid">
        <div class="full">
          <label>Nombre descriptivo</label>
          <input type="text" id="f-name" placeholder="Ej. Nodo Singapore 1">
        </div>
        <div>
          <label>Host SSH *</label>
          <input type="text" id="f-ssh-host" required placeholder="sg1.example.com">
        </div>
        <div>
          <label>Puerto SSH *</label>
          <input type="number" id="f-ssh-port" required min="1" max="65535" value="22">
          <div class="preset-row">
            <span class="preset" onclick="document.getElementById('f-ssh-port').value=22">22 (OpenSSH)</span>
            <span class="preset" onclick="document.getElementById('f-ssh-port').value=442">442 (Dropbear)</span>
          </div>
        </div>
        <div>
          <label>Usuario SSH *</label>
          <input type="text" id="f-ssh-user" required placeholder="ssh-user">
        </div>
        <div>
          <label>Contraseña SSH <span id="pass-hint" style="color:var(--muted)"></span></label>
          <input type="password" id="f-ssh-pass" placeholder="Contraseña">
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
            <label for="f-auto">Reconexión automática si se cae la sesión SSH (watchdog persistente)</label>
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

<div class="toast" id="toast"></div>

<script>
let tunnelsCache = [];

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
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Error en la petición');
  }
  return data;
}

async function refreshList() {
  try {
    const data = await api('list');
    tunnelsCache = data.tunnels;
    renderTunnels(data.tunnels);
  } catch (e) {
    toast('Error: ' + e.message);
  }
}

function renderTunnels(list) {
  const wrap = document.getElementById('tunnel-list');
  const running = list.filter(t => t.runtime.status === 'running').length;
  const stopped = list.filter(t => t.runtime.status === 'stopped').length;
  document.getElementById('stat-total').textContent = list.length;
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

    return `
      <div class="tunnel-card">
        <div class="tunnel-top">
          <div class="tunnel-info">
            <div class="tunnel-name">
              <span class="dot ${dotCls}" title="${stTitle}"></span>
              <span>${esc(t.name)}</span>
              <button class="uri-chip" onclick="copyRaw('${esc(uri)}')" title="Copiar ${esc(uri)}">
                <span>${esc(uri)}</span>
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
              ${t.runtime.uptime ? `<span class="uptime-tag">${esc(t.runtime.uptime)}</span>` : ''}
            </div>
            <div class="tunnel-meta">
              <span class="mono">${esc(t.ssh_user)}@${esc(t.ssh_host)}:${esc(t.ssh_port)}</span>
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

function openFormModal(id = '') {
  const f = document.getElementById('tunnel-form');
  f.reset();
  document.getElementById('f-id').value = id;
  if (id) {
    const t = tunnelsCache.find(x => x.id === id);
    if (!t) return;
    document.getElementById('form-title').textContent = 'Editar Túnel: ' + t.name;
    document.getElementById('f-name').value = t.name;
    document.getElementById('f-ssh-host').value = t.ssh_host;
    document.getElementById('f-ssh-port').value = t.ssh_port;
    document.getElementById('f-ssh-user').value = t.ssh_user;
    document.getElementById('f-ssh-pass').value = '';
    document.getElementById('f-ssh-pass').required = false;
    document.getElementById('pass-hint').textContent = '(dejar vacío para conservar)';
    document.getElementById('f-listen-host').value = t.listen_host;
    document.getElementById('f-listen-port').value = t.listen_port;
    document.getElementById('f-auto').checked = !!t.auto_reconnect;
    document.getElementById('f-notes').value = t.notes || '';
  } else {
    document.getElementById('form-title').textContent = 'Nuevo Túnel SSH SOCKS5';
    document.getElementById('f-ssh-port').value = 22;
    document.getElementById('f-listen-host').value = '127.0.0.1';
    document.getElementById('f-listen-port').value = 1080 + tunnelsCache.length;
    document.getElementById('f-ssh-pass').required = true;
    document.getElementById('pass-hint').textContent = '*';
    document.getElementById('f-auto').checked = true;
  }
  openModal('form-modal');
}

async function saveTunnel(ev) {
  ev.preventDefault();
  const btn = document.getElementById('save-btn');
  btn.disabled = true;
  try {
    const payload = {
      id: document.getElementById('f-id').value || null,
      name: document.getElementById('f-name').value,
      ssh_host: document.getElementById('f-ssh-host').value,
      ssh_port: parseInt(document.getElementById('f-ssh-port').value, 10),
      ssh_user: document.getElementById('f-ssh-user').value,
      ssh_pass: document.getElementById('f-ssh-pass').value,
      listen_host: document.getElementById('f-listen-host').value,
      listen_port: parseInt(document.getElementById('f-listen-port').value, 10),
      auto_reconnect: document.getElementById('f-auto').checked,
      notes: document.getElementById('f-notes').value,
    };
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
    const data = await api('test', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id, url})
    });
    const r = data.result;
    document.getElementById('test-output').style.display = 'block';
    document.getElementById('test-badges').innerHTML = `
      <span class="uri-chip" style="cursor:default"><span class="dot ${r.ok ? 'dot-running' : 'dot-stopped'}"></span>HTTP ${r.http_code}</span>
      <span class="uri-chip" style="cursor:default">${r.latency_ms} ms</span>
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

refreshList();
setInterval(refreshList, 3000);
</script>
</body>
</html>
