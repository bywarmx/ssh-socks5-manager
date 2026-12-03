# SSH SOCKS5 Manager

Panel web ligero en **PHP puro** (sin frameworks ni dependencias externas) para crear, editar, iniciar, detener, monitorear y probar múltiples **puentes SOCKS5 persistentes** sobre **SSH (`ssh -N -D`)** y **Xray** (`vless://`, `trojan://`, `vmess://` y JSON outbound como `shadowsocks`, `socks` o `http`), listo para usar con peticiones `curl` en PHP o como Gateway local SOCKS5/HTTP.

## Características

- **SSH y Xray en un solo panel:** soporta túneles `SSH (-D)`, enlaces URI (`vless://`, `trojan://`, `vmess://` con TCP, WebSocket, gRPC, HTTPUpgrade, xHTTP, TLS y Reality) y outbounds **JSON de Xray** (`vless`, `trojan`, `vmess`, `shadowsocks`, `socks`, `http`).
- **Modo OpenClash Mod (`v0.47.110-PC`):**
  - Interfaz estilizada con el tema claro/oscuro de OpenClash (`assets/openclash/css/oc.css`), banner informativo, **My IP** y conmutador rápido de tema Sol/Luna.
  - Gateway unificado sobre `bin/xray` (`socks5://127.0.0.1:1070`, `http://127.0.0.1:7890` configurables) y API interna de estadísticas (`127.0.0.1:10085`) con métricas en vivo (`Up`, `Down`, `Up Total`, `Down Total`, `Connect`, `RAM`, `CPU %`, `Load Avg`).
  - **Proxy Mode (`Rule` | `Global` | `Direct`)**, **Sniffer (`TLS/HTTP/QUIC`)** y **Disable QUIC (`UDP:443`)**.
  - **Proxy Groups (`Failover` / `Load Balance`):** combina múltiples servidores con monitoreo `generate_204` o balanceo round-robin, y prueba de ping paralelo desde el panel.
  - **Perfiles (`reyre-k`, `reyre-s` y personalizados) + Rule Providers (`rule_providers.json`):** 16 listas Clash importables (`reject`, `youtube`, `streaming`, `games`, `netflix`, `tiktok`, `whatsapp`, etc.), selector inline por categoría y descarga de script **`openclash-pc.pac`**.
  - **Pestaña Network Live:** muestra las últimas 150 conexiones por dominio/IP/regla/servidor, pausa/inicio limpio, filtros e inspección JSON de cada conexión.
  - **Auto-proxy de escritorio (`desktop-proxy-sync.php`):** sincroniza opcionalmente el proxy del sistema GNOME (`gsettings`) al iniciar/detener el Gateway para aplicarlo automáticamente al navegador.
- **Múltiples túneles simultáneos:** cada túnel escucha en su propio puerto local (`127.0.0.1:1080`, `127.0.0.1:1081`, etc.) con validación automática anti-colisiones.
- **Watchdog persistente (`runner.php`):** cada túnel corre como demonio independiente con reconexión automática (`ServerAliveInterval=15`), y recarga automática si un servidor Xray TLS con `insecure=1` rota su certificado remoto (`pinnedPeerCertSha256`).
- **Sin `sudo` requerido:** el usuario del servidor web (`www-data`, `nginx`, `apache`) administra los procesos directamente mediante `proc_open` + `sshpass -e` / `bin/xray`.
- **Probador cURL integrado:** ejecuta peticiones HTTPS reales a través de cualquier túnel activo (`CURLPROXY_SOCKS5_HOSTNAME`) mostrando código HTTP, latencia en ms e IP de salida.
- **Logs en tiempo real y exportación:** visor de logs por túnel, snippet PHP listo para copiar y generador de unidad `systemd` para arranque con el sistema.
- **Acceso protegido y seguridad integrada:**
  - Login de acceso con sesión PHP (contraseña inicial por defecto: `123`, editable desde la interfaz; hash guardado en `data/auth.db.php`).
  - Al editar una configuración autenticado se muestran todos los datos (incluida la contraseña SSH con botón mostrar/ocultar y la URI Xray completa).
  - Las contraseñas SSH se pasan por variable de entorno (`SSHPASS`), nunca como argumento visible en `ps`.
  - La base JSON, credenciales, PIDs y logs se guardan en `data/*.php` encabezados por `<?php http_response_code(403); exit; ?>`.

## Protocolos soportados y ejemplos

| Protocolo | Formato aceptado | Transportes / Seguridad | Observaciones |
| :--- | :--- | :--- | :--- |
| **SSH (`-D`)** | Formulario SSH / Clash YAML (`type: ssh`) | OpenSSH (`22`), Dropbear (`442`), `sshpass -e` | Túnel SOCKS5 dinámico con `ServerAliveInterval=15` |
| **VLESS** | **Formulario Manual** / URI `vless://` / JSON Xray / Clash YAML | `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp` (`splithttp`) · `none`, `tls`, `reality` | Soporta `flow` (`xtls-rprx-vision`), `sni`, `fp`, `pbk`, `sid`, `spx` |
| **Trojan** | **Formulario Manual** / URI `trojan://` / JSON Xray / Clash YAML | `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp` · `tls`, `reality` | TLS activo por defecto si no se especifica |
| **VMess** | **Formulario Manual** / URI `vmess://` / JSON Xray / Clash YAML | `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp` · `none`, `tls` | Cifrado configurable (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`) |
| **Shadowsocks** | **Formulario Manual** / **JSON Xray** / Clash YAML (`type: ss`) | Streams TCP/UDP nativos de Xray | Acepta `cipher`/`method` (`aes-256-gcm`, `chacha20-poly1305`, etc.) |
| **SOCKS5 (upstream)** | **Formulario Manual** / **JSON Xray** / Clash YAML (`type: socks5`) | TCP / UDP · Auth usuario/clave opcional | Útil para encadenar otro proxy SOCKS5 externo |
| **HTTP (upstream)** | **Formulario Manual** / **JSON Xray** / Clash YAML (`type: http`) | HTTP CONNECT · Auth y TLS opcionales | Salida a través de un proxy HTTP externo |
| **Gateway local** | Inbound Xray (`buildRouterConfig`) | `socks` (`127.0.0.1:1070`) + `http` (`127.0.0.1:7890`) | Expone ambos protocolos locales hacia tus túneles activos |

> En el modal **`+ Nuevo Servidor`** puedes alternar entre **`Enlace URI / JSON`** (con botones de ejemplo en 1 clic) y **`Formulario Manual`** para llenar campo por campo cualquiera de los protocolos Xray sin armar enlaces a mano.

> **Nota técnica (`wireguard` / `hysteria`):** el binario incluido (`bin/xray` `Xray 26.11.9`) compila soporte para `wireguard` y `hysteria`, pero el parser actual (`parseXrayJsonInput` / `extractXrayOutboundEndpoint` en `lib.php`) exige `settings.vnext[0].address` o `settings.servers[0].address` (o `address` en el nivel raíz), por lo que todavía no acepta esquemas `wireguard` (`peers[0].endpoint`) ni `hysteria` directamente desde la interfaz.

### Ejemplos listos para pegar en el campo **URI o JSON Xray**

#### 1. VLESS + Reality + XTLS Vision (`vless://`)

```text
vless://11111111-1111-1111-1111-111111111111@ejemplo.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&type=tcp#VLESS-Reality
```

#### 2. Trojan + WebSocket + TLS (`trojan://`)

```text
trojan://tu-password@ejemplo.com:443?security=tls&sni=cdn.ejemplo.com&type=ws&host=cdn.ejemplo.com&path=%2Ftrojan#Trojan-WS
```

#### 3. VMess + WebSocket + TLS (`vmess://`)

```text
vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MtV1MiLCJhZGQiOiJlamVtcGxvLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTExMTEtMTExMS0xMTExLTExMTExMTExMTExMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZWplbXBsby5jb20iLCJwYXRoIjoiL3ZtZXNzIiwidGxzIjoidGxzIiwic25pIjoiY2RuLmVqZW1wbG8uY29tIn0=
```

*(Contenido Base64 decodificado equivalente)*:

```json
{
  "v": "2",
  "ps": "VMess-WS",
  "add": "ejemplo.com",
  "port": "443",
  "id": "11111111-1111-1111-1111-111111111111",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "cdn.ejemplo.com",
  "path": "/vmess",
  "tls": "tls",
  "sni": "cdn.ejemplo.com"
}
```

#### 4. Shadowsocks (JSON Xray)

Pega el JSON completo en el campo **URI o JSON Xray** (el panel conserva el `outbound` y crea automáticamente el `inbound` SOCKS5 local):

```json
{
  "remarks": "Shadowsocks-01",
  "protocol": "shadowsocks",
  "settings": {
    "servers": [
      {
        "address": "198.51.100.20",
        "port": 8388,
        "method": "aes-256-gcm",
        "password": "tu-password-ss"
      }
    ]
  }
}
```

#### 5. Proxy SOCKS5 o HTTP upstream (JSON Xray)

```json
{
  "remarks": "SOCKS5-Chain",
  "protocol": "socks",
  "settings": {
    "servers": [
      {
        "address": "198.51.100.30",
        "port": 1080,
        "users": [
          {
            "user": "usuario",
            "pass": "clave"
          }
        ]
      }
    ]
  }
}
```

```json
{
  "remarks": "HTTP-Upstream",
  "protocol": "http",
  "settings": {
    "servers": [
      {
        "address": "198.51.100.40",
        "port": 8080,
        "users": [
          {
            "user": "usuario",
            "pass": "clave"
          }
        ]
      }
    ]
  }
}
```

### Ejemplos manuales uno a uno en YAML (`Servers (proxies)`)

En **Editar Servers YAML** (o en suscripciones `.yaml`) puedes definir cualquier protocolo de forma manual sin usar `uri:`. Copia solo el protocolo que necesites bajo `proxies:`:

#### SSH (`type: ssh`)

```yaml
proxies:
  - name: "SSH Singapore 1"
    type: ssh
    server: ssh-sg1.ejemplo.org
    port: 442
    username: usuario-ssh
    password: "123"
    listen-host: 127.0.0.1
    listen-port: 1080
    auto-reconnect: true
```

#### VLESS Reality (`type: vless`)

```yaml
proxies:
  - name: "VLESS Reality Manual"
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    flow: xtls-rprx-vision
    network: tcp
    tls: true
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 01ab
    listen-host: 127.0.0.1
    listen-port: 1081
```

#### Trojan WebSocket + TLS (`type: trojan`)

```yaml
proxies:
  - name: "Trojan WS TLS Manual"
    type: trojan
    server: 198.51.100.2
    port: 443
    password: tu-password-trojan
    network: ws
    tls: true
    sni: cdn.ejemplo.com
    ws-opts:
      path: /trojan
      headers:
        Host: cdn.ejemplo.com
    listen-host: 127.0.0.1
    listen-port: 1082
```

#### VMess WebSocket + TLS (`type: vmess`)

```yaml
proxies:
  - name: "VMess WS TLS Manual"
    type: vmess
    server: 198.51.100.3
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    cipher: auto
    network: ws
    tls: true
    servername: cdn.ejemplo.com
    ws-opts:
      path: /vmess
      headers:
        Host: cdn.ejemplo.com
    listen-host: 127.0.0.1
    listen-port: 1083
```

#### Shadowsocks (`type: ss`)

```yaml
proxies:
  - name: "Shadowsocks Manual"
    type: ss
    server: 198.51.100.4
    port: 8388
    cipher: aes-256-gcm
    password: tu-password-ss
    listen-host: 127.0.0.1
    listen-port: 1084
```

#### SOCKS5 upstream (`type: socks5`)

```yaml
proxies:
  - name: "SOCKS5 Upstream Manual"
    type: socks5
    server: 198.51.100.5
    port: 1080
    username: usuario
    password: clave
    listen-host: 127.0.0.1
    listen-port: 1085
```

#### HTTP upstream TLS (`type: http`)

```yaml
proxies:
  - name: "HTTP Upstream TLS Manual"
    type: http
    server: 198.51.100.6
    port: 8443
    username: usuario
    password: clave
    tls: true
    sni: proxy.ejemplo.com
    listen-host: 127.0.0.1
    listen-port: 1086
```

## Requisitos

- Linux con **PHP >= 8.1** (`php-cli`, `php-fpm` o `mod_php`, extensiones `curl`, `posix`, opcional `pcntl`)
- `openssh-client` (`/usr/bin/ssh`)
- `sshpass` (`/usr/bin/sshpass`)
- *(Opcional, para túneles VLESS / Trojan / VMess y modo OpenClash Gateway)* binario `xray` en `bin/xray` con permisos de ejecución
- Nginx o Apache

En Debian/Ubuntu:
```bash
sudo apt update
sudo apt install -y openssh-client sshpass php-cli php-curl php-fpm
```

## Instalación

1. Clona el repositorio dentro del root web (ejemplo `/var/www/html/socks-manager`):
   ```bash
   git clone https://github.com/bywarmx/ssh-socks5-manager.git /var/www/html/socks-manager
   cd /var/www/html/socks-manager
   ```

2. Asegúrate de que el usuario del servidor web (`www-data`) tenga permisos de escritura en `data/`:
   ```bash
   sudo chown -R $USER:www-data /var/www/html/socks-manager
   chmod 2775 /var/www/html/socks-manager/data
   ```

3. *(Opcional recomendado para Nginx)* Bloquea explícitamente cualquier acceso directo a `data/` en tu server block:
   ```nginx
   location ^~ /socks-manager/data/ {
       deny all;
       return 403;
   }
   ```

4. Abre en el navegador e inicia sesión (contraseña inicial: `123`, cámbiala desde el icono de llave en la cabecera):
   ```text
   http://localhost/socks-manager/
   ```

## Uso desde PHP cURL

Una vez iniciado un túnel (por ejemplo en `127.0.0.1:1080`), úsalo directamente en `php-curl`:

```php
<?php
$ch = curl_init('https://api.ipify.org?format=json');
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_PROXY          => '127.0.0.1:1080',
    CURLOPT_PROXYTYPE      => CURLPROXY_SOCKS5_HOSTNAME,
    CURLOPT_TIMEOUT        => 20,
]);

$response = curl_exec($ch);
curl_close($ch);
echo $response;
```

Consulta más ejemplos (incluyendo rotación multi-puerto) en [`examples/curl-proxy.php`](examples/curl-proxy.php).

## Estructura del proyecto

```text
ssh-socks5-manager/
├── index.php               # Interfaz web + login + OpenClash UI + API JSON
├── lib.php                 # Lógica de perfiles SSH/Xray, OpenClash Router, auth y exportadores
├── runner.php              # Watchdog CLI por túnel y del Gateway OpenClash
├── desktop-proxy-sync.php  # Sincronizador opcional de proxy GNOME/navegador (systemd --user)
├── rule_providers.json     # Packs de reglas Clash (AdBlock/Reject, YouTube, Streaming, Games, etc.)
├── assets/openclash/       # Hoja de estilos oc.css, iconos y fuente del tema OpenClash
├── bin/
│   └── index.php           # Guardia HTTP 403 (colocar aquí el binario ejecutable xray)
├── data/
│   └── index.php           # Guardia HTTP 403 (aquí se generan DB, router, auth, PIDs y logs)
├── examples/
│   └── curl-proxy.php      # Ejemplos de uso con PHP cURL
├── .gitignore
├── LICENSE
└── README.md
```

## API JSON (`?api=...`)

Todos los endpoints (excepto `login` y `logout`) requieren sesión iniciada (devuelven `401` si no hay sesión).

| Método | Endpoint | Descripción |
| :--- | :--- | :--- |
| `POST` | `?api=login` | Inicia sesión verificando `password`. |
| `POST` | `?api=logout` | Cierra la sesión actual. |
| `POST` | `?api=change_password` | Actualiza la contraseña de acceso (`current_password`, `new_password`, `confirm_password`). |
| `GET` | `?api=list` | Lista túneles y estado en vivo (`running`, `connecting`, `stopped`, PID, uptime). |
| `POST` | `?api=save` | Crea o edita un perfil de túnel (reinicia automáticamente si estaba activo). |
| `POST` | `?api=action` | Ejecuta `start`, `stop`, `restart` o `delete` sobre un `id`. |
| `POST` | `?api=test` | Prueba una URL vía `php-curl` usando el SOCKS5 del túnel indicado. |
| `GET` | `?api=logs&id=...` | Devuelve las últimas líneas del log del túnel. |
| `GET` | `?api=export&id=...` | Genera el snippet PHP cURL y la unidad `systemd` del túnel. |
| `POST` | `?api=router_action` | Inicia, detiene o reinicia el Gateway OpenClash (`start`, `stop`, `restart`). |
| `POST` | `?api=router_save` | Guarda puertos, `proxy_mode`, `sniffer`, `disable_quic`, Regla Global y `auto_system_proxy`. |
| `POST` | `?api=router_rule_save` | Crea o edita una regla (`domain`, `full`, `keyword`, `ip`, `clash`). |
| `POST` | `?api=router_rule_target` | Cambia en 1 clic el destino de una regla y recarga el Gateway. |
| `POST` | `?api=router_rule_toggle` | Activa o apaga el switch de una regla y recarga el Gateway si está activo. |
| `POST` | `?api=router_rule_move` | Sube o baja la prioridad (`up`/`down`) de una regla. |
| `POST` | `?api=router_rule_delete` | Elimina una regla del Gateway OpenClash. |
| `POST` | `?api=router_group_save` | Crea o edita un Proxy Group (`failover` o `load_balance`). |
| `POST` | `?api=router_group_delete` | Elimina un Proxy Group. |
| `POST` | `?api=router_rule_import_provider` | Importa en 1 clic un Rule Provider desde `rule_providers.json`. |
| `POST` | `?api=router_profile_apply_reyre` | Aplica la plantilla `reyre-k` o `reyre-s` usando tus servidores locales. |
| `POST` | `?api=router_profile_save` / `_switch` / `_delete` | Guarda, cambia o elimina perfiles de configuración del Gateway. |
| `POST` | `?api=router_ping` | Mide en paralelo latencia HTTP (`generate_204`) de todos los túneles activos. |
| `GET` | `?api=router_myip` | Consulta IP pública, país e ISP saliendo por el Gateway. |
| `GET` | `?api=router_pac` | Devuelve o descarga el script `openclash-pc.pac`. |
| `GET` | `?api=router_network` / `POST` `?api=router_network_clear` | Lista las últimas 150 conexiones del Gateway o limpia el historial. |
| `POST` | `?api=router_close_connections` | Limpia sesiones/logs y recarga limpiamente el Gateway. |
| `GET` | `?api=router_config_raw` | Devuelve la configuración generada de Xray Core JSON y perfil activo. |
| `POST` | `?api=router_test` | Prueba una URL vía el Gateway OpenClash y muestra qué regla coincidió. |

## Licencia

MIT © [bywarrior](LICENSE)
