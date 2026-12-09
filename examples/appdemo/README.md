# Demo de rutas Goxis

Ejecuta desde la raíz del repositorio:

```powershell
go run ./examples/appdemo
```

Si el puerto 8080 ya está ocupado, cambia el listener sin modificar el demo:

```powershell
$env:GOXIS_APPDEMO_ADDR = '127.0.0.1:18080'
go run ./examples/appdemo
```

El demo genera tokens de access para `demo-admin` y `demo-viewer`, y los imprime en consola. El `viewer` solo tiene permiso general `read`; el rol `admin` tiene `*`. La clave del panel se conserva en `logs/appdemo-jwt.key` para mantener válida su cookie después de reiniciar. En aplicaciones reales, configura `JWT_SECRET` con al menos 32 bytes aleatorios y guárdalo en un gestor de secretos.

| Ruta | Acceso | Resultado esperado |
| --- | --- | --- |
| `GET /api/public` | Pública | `200` sin token |
| `GET /api/public/private` | Privada, sin rol requerido | `200` con admin o viewer; `401` sin access token |
| `GET /api/public/admin` | Requiere el rol `admin` | `200` con admin; `403` con viewer; `401` sin token |
| `GET /api/public/member` | Privada, sin rol requerido | `200` con cualquier access token válido |
| `GET /api/public/rate-limited` | Pública, 2 solicitudes/minuto | `200` en las primeras dos; después `429` |
| `GET /api/public/queued` | Pública, demora simulada de 750 ms, 2 handlers activos y 2 en espera | `200`; una quinta petición simultánea recibe `503` |

Las rutas se registran juntas en un solo `public.RegisterRoutes(...)`. Cada ruta tiene método y path únicos. `RateLimit`, `MaxConcurrent` y `QueueLimit` se aplican individualmente a cada combinación de método y path.

Ejemplos PowerShell, reemplazando el token por el valor impreso al iniciar:

```powershell
curl.exe http://localhost:8080/api/public
curl.exe http://localhost:8080/api/public/private -H "Authorization: Bearer <ADMIN_TOKEN>"
curl.exe http://localhost:8080/api/public/admin -H "Authorization: Bearer <VIEWER_TOKEN>"
curl.exe http://localhost:8080/api/public/member -H "Authorization: Bearer <VIEWER_TOKEN>"
```

## Verificación del piloto

Con el demo encendido en una terminal, ejecuta el smoke check en otra. Copia los tokens impresos al iniciar:

```powershell
.\examples\appdemo\smoke-check.ps1 -AdminToken '<ADMIN_TOKEN>' -ViewerToken '<VIEWER_TOKEN>' -BaseUrl 'http://127.0.0.1:18080'
```

El script valida lectura pública (`200`), rechazo sin token (`401`), acceso admin (`200`), denegación al viewer (`403`), rate limit (`429`), saturación de cola (`503`) y que el flujo SSE del panel acepte la sesión de administrador. La prueba consume el límite del endpoint dedicado; reinicia el demo antes de repetirla para reiniciar sus contadores en memoria.

### Latencia de la ruta con cola

En Chromium se enviaron tres pares de solicitudes a `/api/public/queued`, con
60 ms entre las dos solicitudes de cada par y esperando a que ambas terminaran
antes de iniciar el siguiente. Las seis devolvieron `200` en ambas mediciones.

| Medición | Demora del demo | p95 total | Cola en la solicitud p95 | Handler en la solicitud p95 |
| --- | ---: | ---: | ---: | ---: |
| Antes | 3000 ms | 5947 ms | 2945 ms | 3002 ms |
| Después | 750 ms | 1442 ms | 691 ms | 751 ms |

El p95 bajó 4505 ms (75,8 %). El panel sigue sugiriendo acortar el handler
porque es el tramo que más pesa en la solicitud p95 de esta muestra.
Consulta [cómo se calcula el desglose](../../app/README.md#panel-local-de-administración).

### Comparar uno y dos handlers concurrentes

La prueba en Chromium usó diez ráfagas de cinco solicitudes simultáneas por
configuración. Cada ráfaga empezó después de terminar la anterior. Se mantuvo
`QueueLimit=1` y la demora de 750 ms. En esa prueba, la variante con valor 2 se compiló aparte.
El demo ahora usa `MaxConcurrent=2`. Los códigos se leyeron de las respuestas en el
navegador y los tiempos de la instantánea SSE del dashboard.

| Medición de 50 solicitudes | `MaxConcurrent=1` | `MaxConcurrent=2` |
| --- | ---: | ---: |
| HTTP 200 | 20 (40 %) | 30 (60 %) |
| HTTP 503 | 30 (60 %) | 20 (40 %) |
| p95 total | 1501,72 ms | 1501,96 ms |
| p95 de las solicitudes admitidas | 1501,81 ms | 1501,97 ms |
| Espera media de las admitidas | 375,38 ms | 250,26 ms |
| p95 de espera de las admitidas | 751,09 ms | 751,09 ms |
| Cola en la solicitud del p95 total | 750,71 ms | 750,99 ms |

Con dos turnos se completó una solicitud más por ráfaga y la espera media
bajó 33,3 %. En ambas configuraciones una solicitud por ráfaga ocupó el único
lugar de espera y aguardó aproximadamente 750 ms. Eso mantuvo el p95 total
cerca de 1,5 s.

### Comparar uno y dos lugares en cola

Con `MaxConcurrent=2` y el handler de 750 ms, Chromium repitió diez ráfagas
de cinco solicitudes simultáneas por variante. Cada ráfaga terminó antes de
iniciar la siguiente. La variante con `QueueLimit=2` se compiló aparte. El
demo ahora usa `QueueLimit=2`.

| Medición de 50 solicitudes | `QueueLimit=1` | `QueueLimit=2` |
| --- | ---: | ---: |
| HTTP 200 | 30 (60 %) | 40 (80 %) |
| HTTP 503 | 20 (40 %) | 10 (20 %) |
| p95 total | 1501,89 ms | 1502,00 ms |
| p95 de las solicitudes admitidas | 1501,97 ms | 1502,00 ms |
| Espera media de las admitidas | 250,23 ms | 375,32 ms |
| p95 de espera de las admitidas | 751,01 ms | 751,06 ms |
| Cola en la solicitud del p95 total | 750,81 ms | 751,01 ms |

El segundo lugar en cola admitió una solicitud adicional por ráfaga. Los
dos turnos liberados tras unos 750 ms permitieron servir ambas solicitudes
en espera en la misma tanda. Por eso subió la espera media sin un cambio
apreciable en el p95.

### Ráfagas de ocho con la configuración actual

Con `MaxConcurrent=2`, `QueueLimit=2` y el mismo handler de 750 ms, se
ejecutaron en Chromium diez ráfagas de ocho solicitudes. Cada ráfaga terminó
antes de iniciar la siguiente. Los tiempos se obtuvieron del SSE del panel.

| Medición | 5 por ráfaga (50) | 8 por ráfaga (80) |
| --- | ---: | ---: |
| HTTP 200 | 40 (80 %) | 40 (50 %) |
| HTTP 503 | 10 (20 %) | 40 (50 %) |
| p95 total | 1502,00 ms | 1501,84 ms |
| p95 de solicitudes admitidas | 1502,00 ms | 1501,92 ms |
| Espera media de las admitidas | 375,32 ms | 375,32 ms |
| p95 de espera de las admitidas | 751,06 ms | 750,93 ms |

Se completaron cuatro solicitudes por ráfaga en ambas cargas. Dos
iniciaron el handler y dos esperaron un turno. Las tres solicitudes
adicionales por ráfaga recibieron 503, por lo que la espera y el p95 de
las admitidas permanecieron prácticamente iguales.

### Comparar dos y cuatro handlers con ráfagas de ocho

Chromium lanzó diez ráfagas de ocho solicitudes por variante sobre HTTP/2
multiplexado. Cada ráfaga terminó antes de iniciar la siguiente. Ambas
variantes usaron el handler de 750 ms y `QueueLimit=2`. La variante con
`MaxConcurrent=4` se compiló aparte.

| Medición de 80 solicitudes | `MaxConcurrent=2` | `MaxConcurrent=4` |
| --- | ---: | ---: |
| HTTP 200 | 40 (50 %) | 60 (75 %) |
| HTTP 503 | 40 (50 %) | 20 (25 %) |
| p95 total | 1501,93 ms | 1501,86 ms |
| p95 de solicitudes admitidas | 1502,09 ms | 1501,90 ms |
| Espera media de las admitidas | 375,35 ms | 250,24 ms |
| p95 de espera de las admitidas | 751,06 ms | 750,98 ms |

Con cuatro handlers, dos solicitudes adicionales por ráfaga empezaron
de inmediato. Dos siguieron esperando un turno, así que su espera se
mantuvo cerca de 750 ms. El demo conserva `MaxConcurrent=2` y `QueueLimit=2`.

### Aplicar los límites en una aplicación piloto

El handler de este demo pasa la mayor parte del tiempo en una espera
artificial. En un proyecto real, el límite de concurrencia de cada ruta
debe ajustarse con el handler y las dependencias reales bajo carga. Mide
p95, 503 y saturación de CPU o del pool de base de datos antes de ampliar
los turnos. Los límites de cola y concurrencia operan por proceso, por lo
que varias réplicas pueden admitir más solicitudes en conjunto.

Para comprobar el apagado ordenado, mantén solicitudes a `/api/public/queued` activas y pulsa `Ctrl+C` en la terminal del demo. El servidor deja de aceptar conexiones, espera hasta 10 segundos por solicitudes activas y luego cierra el escritor de logs. Si se agota ese plazo, el cierre devuelve un error visible.

Estas verificaciones son un smoke test local, no un benchmark ni una garantía de comportamiento bajo tráfico de producción. Antes de desplegar varias instancias, recuerda que rate limits y colas son locales al proceso.

El demo configura CORS para los orígenes de desarrollo declarados y permite credenciales de navegador para la sesión por cookie. No instala `OriginGuard`, así que las rutas públicas también se pueden abrir directamente. Un frontend separado debe usar `credentials: "include"`; no se acepta `*` junto con credenciales. CORS no autentica clientes: las rutas privadas usan access tokens y RBAC.

El panel se limita a loopback y queda en `http://127.0.0.1:8080/_goxis/admin`. Inicia sesión con usuario `admin` y contraseña `admin`. Esas credenciales son exclusivas para desarrollo y no deben usarse en una aplicación real. El panel emite una cookie de sesión HttpOnly mediante `security/token`; no pide ni guarda tokens en el navegador. La interfaz incluida se sirve en el mismo origen y usa la cookie automáticamente; `AllowCredentials` en CORS permite además que los orígenes de desarrollo explícitos hagan llamadas con cookie.

El demo deja `SecureCookie` desactivado para funcionar por HTTP en loopback. Si lo sirves detrás de un reverse proxy que termina TLS, establece `GOXIS_ADMIN_SECURE_COOKIE=true`; en HTTPS directo Goxis marca la cookie `Secure` automáticamente.

Los logs se escriben en `logs/goxis-appdemo.log` y se conservan al reiniciar. La rotación mantiene cinco archivos de hasta 10 MiB cada uno. El panel también carga las líneas recientes de esos archivos al iniciar.

El demo inicia por HTTP/1.1 sobre TCP. Para probar la negociación HTTPS con el panel,
usa la [configuración HTTPS y QUIC de la aplicación](../../app/README.md#https-sobre-tcp-y-http3-sobre-udp)
y sigue la [verificación de RunTLS](../../app/README.md#verificar-la-negociación-de-runtls).


### Ver métricas del laboratorio QUIC

En PowerShell, ejecuta `$env:GOXIS_APPDEMO_QUIC_LAB = '1'` antes de iniciar
el demo. En una shell POSIX usa `GOXIS_APPDEMO_QUIC_LAB=1 go run ./examples/appdemo`.
En **Rendimiento → QUIC de laboratorio** deben aparecer dos handshakes
completados, uno por extremo del intercambio de loopback. Los contadores
de pérdidas y CE registran solo eventos observados. La prueba con pérdida,
latencia variable y CE se ejecuta por separado con
`go test ./internal/quiclab -run TestUDPHandshakeWithVariableLatencyLossAndReordering`.
