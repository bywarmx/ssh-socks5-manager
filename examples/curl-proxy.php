<?php

/**
 * Ejemplo 1: Petición cURL simple usando un túnel SOCKS5 activo en 127.0.0.1:1080
 */
function fetchViaSocks5(string $url, string $proxy = '127.0.0.1:1080'): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_PROXY          => $proxy,
        CURLOPT_PROXYTYPE      => CURLPROXY_SOCKS5_HOSTNAME, // Resuelve DNS en el servidor remoto
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_FOLLOWLOCATION => true,
    ]);

    $body  = curl_exec($ch);
    $http  = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error = curl_error($ch);
    curl_close($ch);

    return [
        'http'  => $http,
        'error' => $error,
        'body'  => $body,
    ];
}

// Uso con un solo túnel
$res = fetchViaSocks5('https://api.ipify.org?format=json', '127.0.0.1:1080');
echo "HTTP {$res['http']}: {$res['body']}\n";

// Ejemplo 2: Rotación entre múltiples túneles activos en distintos puertos
$proxies = ['127.0.0.1:1080', '127.0.0.1:1081', '127.0.0.1:1082'];
$selected = $proxies[array_rand($proxies)];
$res2 = fetchViaSocks5('https://api.ipify.org?format=json', $selected);
echo "Via {$selected} -> HTTP {$res2['http']}: {$res2['body']}\n";
