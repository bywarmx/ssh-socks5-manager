# SSH SOCKS5 Manager

Panel web ligero en **PHP puro** (sin frameworks ni dependencias externas) para crear, editar, iniciar, detener, monitorear y probar múltiples **puentes SOCKS5 persistentes** sobre SSH (`ssh -N -D`), listo para usar con peticiones `curl` en PHP.

## Características

- **Múltiples túneles simultáneos:** cada servidor SSH escucha en su propio puerto local (`127.0.0.1:1080`, `127.0.0.1:1081`, etc.) con validación automática anti-colisiones.
- **Watchdog persistente (`runner.php`):** cada túnel corre como demonio independiente en segundo plano con reconexión automática (`ServerAliveInterval=15`, reintento cada 3s si cae la sesión).
- **Sin `sudo` requerido:** el usuario del servidor web (`www-data`, `nginx`, `apache`) administra los procesos directamente mediante `proc_open` + `sshpass -e`.
- **Probador cURL integrado:** ejecuta peticiones HTTPS reales a través de cualquier túnel activo (`CURLPROXY_SOCKS5_HOSTNAME`) mostrando código HTTP, latencia en ms e IP de salida.
- **Logs en tiempo real y exportación:** visor de logs por túnel, snippet PHP listo para copiar y generador de unidad `systemd` para arranque con el sistema.
- **Seguridad integrada:**
  - Las contraseñas SSH se pasan por variable de entorno (`SSHPASS`), nunca como argumento visible en `ps`.
  - La base JSON, PIDs y logs se guardan en `data/*.php` encabezados por `<?php http_response_code(403); exit; ?>`.
  - La API `list` nunca devuelve contraseñas al navegador.

## Requisitos

- Linux con **PHP >= 8.1** (`php-cli`, `php-fpm` o `mod_php`, extensiones `curl`, `posix`, opcional `pcntl`)
- `openssh-client` (`/usr/bin/ssh`)
- `sshpass` (`/usr/bin/sshpass`)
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

4. Abre en el navegador:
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
├── index.php               # Interfaz web + API JSON
├── lib.php                 # Lógica de perfiles, procesos, cURL test y exportadores
├── runner.php              # Watchdog CLI por túnel (auto-reconexión SSH)
├── data/
│   └── index.php           # Guardia HTTP 403 (aquí se generan DB, PIDs y logs en runtime)
├── examples/
│   └── curl-proxy.php      # Ejemplos de uso con PHP cURL
├── .gitignore
├── LICENSE
└── README.md
```

## API JSON (`?api=...`)

| Método | Endpoint | Descripción |
| :--- | :--- | :--- |
| `GET` | `?api=list` | Lista túneles y estado en vivo (`running`, `connecting`, `stopped`, PID, uptime). |
| `POST` | `?api=save` | Crea o edita un perfil de túnel (reinicia automáticamente si estaba activo). |
| `POST` | `?api=action` | Ejecuta `start`, `stop`, `restart` o `delete` sobre un `id`. |
| `POST` | `?api=test` | Prueba una URL vía `php-curl` usando el SOCKS5 del túnel indicado. |
| `GET` | `?api=logs&id=...` | Devuelve las últimas líneas del log del túnel. |
| `GET` | `?api=export&id=...` | Genera el snippet PHP cURL y la unidad `systemd` del túnel. |

## Licencia

MIT © [bywarrior](LICENSE)
