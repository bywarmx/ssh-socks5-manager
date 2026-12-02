# SSH SOCKS5 Manager

Panel web ligero en **PHP puro** (sin frameworks ni dependencias externas) para crear, editar, iniciar, detener, monitorear y probar múltiples **puentes SOCKS5 persistentes** sobre **SSH (`ssh -N -D`)** y **Xray (`vless://`, `trojan://`, `vmess://`)**, listo para usar con peticiones `curl` en PHP.

## Características

- **SSH y Xray en un solo panel:** soporta túneles `SSH (-D)` y enlaces `vless://`, `trojan://` o `vmess://` (TCP, WebSocket, gRPC, HTTPUpgrade, xHTTP, TLS y Reality).
- **Múltiples túneles simultáneos:** cada túnel escucha en su propio puerto local (`127.0.0.1:1080`, `127.0.0.1:1081`, etc.) con validación automática anti-colisiones.
- **Watchdog persistente (`runner.php`):** cada túnel corre como demonio independiente en segundo plano con reconexión automática (`ServerAliveInterval=15`, reintento cada 3s si cae la sesión).
- **Sin `sudo` requerido:** el usuario del servidor web (`www-data`, `nginx`, `apache`) administra los procesos directamente mediante `proc_open` + `sshpass -e` / `bin/xray`.
- **Probador cURL integrado:** ejecuta peticiones HTTPS reales a través de cualquier túnel activo (`CURLPROXY_SOCKS5_HOSTNAME`) mostrando código HTTP, latencia en ms e IP de salida.
- **Logs en tiempo real y exportación:** visor de logs por túnel, snippet PHP listo para copiar y generador de unidad `systemd` para arranque con el sistema.
- **Acceso protegido y seguridad integrada:**
  - Login de acceso con sesión PHP (contraseña inicial por defecto: `123`, editable desde la interfaz; hash guardado en `data/auth.db.php`).
  - Al editar una configuración autenticado se muestran todos los datos (incluida la contraseña SSH con botón mostrar/ocultar y la URI Xray completa).
  - Las contraseñas SSH se pasan por variable de entorno (`SSHPASS`), nunca como argumento visible en `ps`.
  - La base JSON, credenciales, PIDs y logs se guardan en `data/*.php` encabezados por `<?php http_response_code(403); exit; ?>`.

## Requisitos

- Linux con **PHP >= 8.1** (`php-cli`, `php-fpm` o `mod_php`, extensiones `curl`, `posix`, opcional `pcntl`)
- `openssh-client` (`/usr/bin/ssh`)
- `sshpass` (`/usr/bin/sshpass`)
- *(Opcional, para túneles VLESS / Trojan / VMess)* binario `xray` en `bin/xray` con permisos de ejecución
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
├── index.php               # Interfaz web + login + API JSON
├── lib.php                 # Lógica de perfiles SSH/Xray, auth, procesos, cURL test y exportadores
├── runner.php              # Watchdog CLI por túnel (auto-reconexión SSH/Xray)
├── bin/
│   └── index.php           # Guardia HTTP 403 (colocar aquí el binario ejecutable xray)
├── data/
│   └── index.php           # Guardia HTTP 403 (aquí se generan DB, auth, PIDs y logs en runtime)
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

## Licencia

MIT © [bywarrior](LICENSE)
