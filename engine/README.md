# Motor nativo HTTP/1.1 de Goxis

`github.com/AndresGT/Goxis/engine` es un servidor **experimental** implementado
con `net`, `crypto/tls`, lectores/escritores propios y la biblioteca estándar.
Ni el paquete ni su ejemplo importan `net/http`, tampoco transitivamente.
No se copió código de otros frameworks ni se añadieron dependencias.

Este motor sirve HTTP/1.1 sobre TCP/TLS. `app.Run` y `app.NewNativeServer`
sirven las rutas de Goxis mediante este transporte. El router, el middleware y el panel reciben solicitudes y respuestas nativas.

## Ejecutar el motor

```sh
go run ./examples/enginedemo
curl --http1.1 http://127.0.0.1:8081/health
curl --http1.1 --data-binary 'hola' http://127.0.0.1:8081/echo
curl --http1.1 -H 'Transfer-Encoding: chunked' --data-binary 'hola' http://127.0.0.1:8081/echo
```

La dirección puede configurarse con `GOXIS_ENGINE_ADDR`. El ejemplo escucha en
loopback por defecto y cierra ordenadamente ante SIGINT/SIGTERM.

```go
server, err := engine.New(engine.Config{}, func(ctx *engine.Context) error {
    return ctx.JSON(engine.StatusOK, map[string]string{"status": "ok"})
})
if err != nil { return err }
return server.ListenAndServe("127.0.0.1:8081")
```

El motor recibe un `Handler func(*Context) error`. No contiene un segundo router:
el ejemplo usa un switch pequeño para demostrar el transporte. El middleware
nativo usa `func(Handler) Handler`, aplicado en orden de registro. El ejemplo ejecuta el transporte directamente.

## Componentes y contrato

- `server.go`: aceptación, admisión, TLS, deadlines, keep-alive, dispatch y cierre.
- `parser.go`: request line, campos, autoridad, framing, chunks y trailers.
- `response.go`: estado de respuesta, validación, serialización y streaming.
- `types.go`: solicitud, cabeceras, contexto, configuración y errores propios.

La referencia normativa es [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)
y [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html). Esta primera versión
no constituye una certificación de cumplimiento completo ni una versión estable.

`Request.Body` contiene bytes propios y acotados, leídos **antes** del handler.
`RawTarget` conserva el target original; el transporte no limpia ni colapsa rutas.
`Request.Host` es la autoridad efectiva: en absolute-form procede del target,
aunque el campo Host recibido tenga otro valor. `Header` conserva múltiples
valores usando nombres en minúsculas; se accede mediante Get/Values/Set/Add/Del.
La validación de framing sucede antes de ejecutar código de aplicación.

Cada request recibe un ID aleatorio de 128 bits y su propio contexto cancelable.
No se confía en el X-Request-ID del cliente. Request y Response pertenecen a una
sola goroutine; el handler no debe retenerlos ni escribir desde goroutines
auxiliares después de regresar.

## Límites por defecto

Un cero en Config selecciona el valor predeterminado; no deshabilita protecciones.
Los valores negativos son inválidos. Se pueden ajustar antes de crear el servidor.

| Recurso | Valor |
| --- | --- |
| Cabeceras, incluyendo request line | 32 KiB |
| Request line | 8 KiB |
| Número de campos | 100 |
| Cuerpo decodificado | 1 MiB |
| Respuesta por solicitud | 8 MiB |
| Cabeceras de respuesta | 32 KiB |
| Metadatos de chunks y trailers | 32 KiB |
| Chunks, incluyendo el terminador | 4096 |
| Conexiones | 256 |
| Handlers simultáneos | 64 |
| Solicitudes por conexión | 100 |
| Cabeceras / handshake TLS | 5 s |
| Cuerpo / contexto del handler | 30 s |
| Escritura | 10 s |
| Conexión persistente inactiva | 60 s |

Se rechazan nuevas conexiones que superen el límite, cerrándolas sin leerlas.
Con handlers saturados se responde 503 y se cierra; no hay cola ilimitada.
Los límites son locales a cada servidor. No hay una goroutine por etapa o por
solicitud: se usa una por conexión aceptada, con el máximo indicado.
El motor no cambia GOMAXPROCS ni configura CPUs globalmente. No agrega panel,
snapshots por petición, timers de estadísticas ni access logs automáticos.

Los límites de payload no son un límite global de memoria: cuerpos de varias
conexiones, buffers y objetos de la aplicación se suman. JSON y el handler pueden
crear sus propias asignaciones antes de Write. Deben medirse presupuestos de
memoria y latencia con la carga real antes de aumentar concurrencia.

## Framing y solicitudes malformadas

- HTTP/1.1 únicamente; otras versiones válidas se rechazan con 505.
- CRLF obligatorio; no se acepta obs-fold ni espacios antes de los dos puntos.
- Se exige exactamente un Host válido, también en absolute-form.
- Content-Length duplicado se rechaza incluso si coincide; no se acepta signo,
  lista ni overflow. CL junto con Transfer-Encoding se rechaza y cierra.
- Transfer-Encoding final debe ser chunked. Codificaciones anteriores no
  implementadas producen 501; chunked repetido o final distinto produce 400.
- Se comprueba tamaño hexadecimal, extensiones, terminadores, metadatos y cuerpo
  acumulado. Los trailers deben declararse y no pueden alterar framing, autoridad,
  autenticación ni otros campos sensibles de procesamiento.
- `Expect: 100-continue` se responde tras validar cabeceras y tamaño declarado;
  otras expectativas producen 417. Todavía no se aplica autenticación antes de
  leer el cuerpo ni se reserva una plaza de handler al enviar 100.
- Tras error de protocolo se cierra la conexión y no se procesan bytes posteriores.
- Las solicitudes pipelined se procesan secuencialmente y mantienen el orden.

Las restricciones estrictas y los límites pueden rechazar mensajes que otras
implementaciones aceptan. Debe verificarse también el framing de cualquier proxy
frontal: un parser propio no elimina por sí solo los riesgos de desincronización.

## Respuestas y streaming

El motor controla Content-Length, Transfer-Encoding, Connection y Trailer.
Asignarlos desde la aplicación produce un error; para cerrar se utiliza
`Response.CloseConnection()`. Los nombres y valores de campos se validan antes
de emitir bytes, impidiendo CR/LF y otros controles inválidos.

La respuesta se mantiene en buffer hasta terminar el handler o ejecutar Flush.
Los errores y pánicos antes de ese compromiso reemplazan el buffer completo por
un 500 genérico: no concatenan otro documento. Después de Flush se cierra ante
error sin completar el último chunk, para señalar una respuesta incompleta.
El status ya enviado no puede corregirse retroactivamente.

Flush activa chunking para streaming; cada llamada debe comprobar su error.
El límite total de respuesta sigue aplicándose, también a SSE. HEAD calcula
la longitud pero no emite cuerpo. Los statuses 204, 205 y 304 no aceptan cuerpo.
El layout de cabeceras, cookies de aplicación y funcionalidades avanzadas deben
configurarse explícitamente: no hay helpers de cookies ni servidor de archivos.

`Config.OnError` recibe error, request ID y pila en caso de pánico. No recibe
cabeceras ni cuerpos. La causa del pánico puede contener secretos de la aplicación;
los diagnósticos deben tener acceso restringido. El callback es síncrono y debe
ser breve. Sin callback se usa el logger estándar de Go, que no importa net/http.
El cliente nunca recibe el valor del pánico ni su pila.

## Cierre y cancelación

`Shutdown(ctx)` deja de aceptar, cierra conexiones que esperan cabeceras/cuerpo
y permite terminar handlers y sus respuestas. Si vence ctx, devuelve su error;
la aplicación puede llamar Close para cancelar contextos y cerrar transportes.
Un servidor admite una sola llamada a Serve.

El deadline del handler es cooperativo: no puede detener código que ignore su
contexto, ni callbacks bloqueados. Tampoco se detecta inmediatamente una desconexión
remota mientras el handler no hace I/O: se observa al escribir o por deadline/cierre.
No se crean goroutines de lectura especulativa para detectar ese caso.

## TLS y evolución

ServeTLS recibe un listener y una configuración de crypto/tls con certificados.
Se clona la configuración, se exige al menos TLS 1.2 y el ALPN TCP es `http/1.1`,
incluidas configuraciones elegidas por GetConfigForClient. TLS no se reimplementa.
El listener TCP no soporta HTTP/2, HTTP/3, CONNECT, Upgrade/WebSocket, HTTP/1.0 ni uploads
streaming en esta versión. No se promete compatibilidad con estos protocolos.

HTTP/3 usa un listener UDP separado, con framing y ciclo de vida propios.
Ambos transportes comparten los tipos nativos de solicitud y respuesta y el
despacho de aplicación. HTTP/2 queda fuera del soporte actual.

## Verificación

```sh
go test ./...
go test -race ./...
go vet ./...
go build ./...
go test -race -count=10 ./engine
go test ./engine -run '^$' -fuzz '^FuzzRequestParser$' -fuzztime=10s -parallel=2
go test ./engine -run '^$' -bench . -benchmem -benchtime=200ms -count=3 -cpu=2
go list -deps ./engine
go list -deps ./examples/enginedemo
```

Las pruebas usan sockets TCP reales y TLS, sin net/http ni httptest. Cubren
solicitudes malformadas, framing ambiguo, límites, pipelining, Continue, HEAD,
chunking, streaming, errores antes/después de compromiso, cancelación, admisión,
concurrencia y cierre. Los benchmarks de parser/serialización no representan
red; NativeRoundTrip añade una conexión persistente en loopback.
Fuzzing breve y pruebas locales no sustituyen una revisión independiente del
parser, campañas prolongadas, interoperabilidad con proxies ni pruebas de carga.

La medición inicial y los resultados de validación están en [BENCHMARKS.md](BENCHMARKS.md).

### HTTP/3 sobre UDP

Usa `goxis.New(goxis.WithHTTP3Advertisement(8443))` para anunciar el puerto
UDP público. El motor añade `Alt-Svc: h3=":8443"; ma=300` a las respuestas
HTTPS sobre TCP. El anuncio es opcional y el puerto puede ser distinto del
puerto TCP. El certificado debe ser válido para el origen en ambos listeners.

Arranca un servidor nativo con `app.NewNativeServer()` y llama a
`tcpServer.ServeTLS(tcpListener, tlsConfig)` para servir HTTP/1.1. En paralelo,
`app.RunHTTP3(ctx, ":8443", tlsConfig)` sirve las mismas rutas y middleware
sobre QUIC. TCP y UDP pueden usar el mismo número de puerto. `app.Run`
sirve HTTP sin TLS. Si usas directamente el motor, configura `engine.Config.HTTP3Port`.

Al cancelar el contexto de HTTP/3, el listener deja de aceptar conexiones
y cada conexión activa recibe GOAWAY en su stream de control. El servidor
rechaza solicitudes tardías y mantiene QUIC abierto para entregar las respuestas
en curso hasta que el cliente cierre o venza el plazo de drenaje. El plazo por
defecto es de 30 segundos y se puede configurar mediante
`engine.Config.HTTP3ShutdownTimeout`. Coordina el cierre TCP por separado con
`tcpServer.Shutdown(ctx)`. Si los dos listeners se administran de forma
independiente, el anuncio puede quedar en la caché del cliente hasta 300 segundos.

Prueba QUIC directamente con `curl --http3-only https://localhost:8443/health`.
Para comprobar el descubrimiento, ejecuta dos veces
`curl --alt-svc alt-svc.cache -w '%{http_version}\n' https://localhost:8443/health`
con un curl que incluya HTTP/3.

HTTP/3 es experimental. Usa `quic-go` para QUIC y `qpack` para cabeceras
con tabla estática. Goxis controla los frames HTTP, las solicitudes, las
respuestas y el despacho. QPACK dinámico, 0-RTT, WebTransport y trailers
quedan fuera del soporte actual. Los límites se aplican por servidor.


### Verificación en navegador

1. Inicia TCP con TLS y UDP con QUIC para el mismo origen, activa
   `WithHTTP3Advertisement` y habilita el panel. En un perfil nuevo, abre
   **Red** en las herramientas de desarrollo y muestra la columna **Protocolo**.
2. Abre una ruta HTTPS. Comprueba que la respuesta inicial use `http/1.1`
   y contenga `Alt-Svc: h3=":<puerto UDP>"; ma=300`. Recarga hasta observar
   `h3`. Conserva el mismo origen y evita forzar QUIC en el navegador.
3. Abre `/_goxis/admin`, inicia sesión y verifica `h3` en el documento,
   `/login` y `/api/events`. En **Rutas**, abre una ruta pública de lectura,
   envía una solicitud y verifica que se muestre su respuesta. Cierra sesión
   y comprueba el `204` sobre `h3`.
4. Detén solo el listener UDP o bloquea UDP en el entorno de prueba. Conserva
   TCP y el perfil del navegador, incluido el anuncio en caché. Abre una ruta
   de lectura y el panel. Espera a que el navegador abandone QUIC y confirma
   `http/1.1`. El tiempo de recuperación depende del cliente y del tipo de
   fallo de red.

Prueba local realizada con Zen 1.25b mediante WebDriver BiDi. Se observaron
la transición automática de `http/1.1` a `h3`, el login, SSE, la prueba de una
ruta y el logout sobre `h3`. Al cerrar el socket UDP, la ruta y el panel
volvieron a responder `200` sobre `http/1.1` en la misma sesión.

Para esta prueba local se importó la CA de desarrollo en un perfil aislado de
Zen y se ajustó `network.http.http3.disable_when_third_party_roots_found` a
`false`. La validación TLS siguió activa. En Chrome 149 el certificado local
bloqueó la migración automática, aunque el flujo del panel funcionó en una
prueba con QUIC forzado. Usa un certificado de confianza pública para verificar
el comportamiento predeterminado de Chrome. [Política de raíces de Mozilla](https://bugzilla.mozilla.org/show_bug.cgi?id=1985341)
y [pruebas QUIC de Chromium](https://www.chromium.org/quic/playing-with-quic/).

### Protocolos y alcance de la migración QUIC

| Protocolo o mecanismo | Estado y trabajo pendiente |
| --- | --- |
| HTTP/1.1, TCP y TLS | HTTP/1.1 pertenece a Goxis. TCP y TLS usan `net` y `crypto/tls`. Se conservan para acceso directo y retorno cuando UDP falla. |
| HTTP/3 y Alt-Svc | Goxis implementa frames, despacho y GOAWAY. Se mantienen el anuncio y la capa HTTP/3 durante el cambio de transporte. |
| QUIC v1 sobre UDP | `quic-go` sigue activo detrás de un adaptador. Goxis ya codifica los varints de HTTP/3. Queda construir el transporte propio: paquetes y frames, conexión y protección de paquetes, integración TLS 1.3, streams, control de flujo, recuperación de pérdidas y congestión. TLS seguirá usando `crypto/tls`. |
| QPACK | La compresión de cabeceras sigue usando `github.com/quic-go/qpack` con tabla estática. QPACK dinámico y sustituir esa biblioteca son trabajos independientes del transporte. |

QUIC v1, TLS 1.3 y la capa HTTP/3 existente bastan como objetivo inicial de
interoperabilidad. HTTP/2, QUIC v2, 0-RTT, las extensiones QUIC DATAGRAM y
WebTransport quedan fuera de esta migración. Referencias
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html),
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) y
[RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html).

#### Núcleo QUIC v1 de laboratorio

`internal/quiclab` analiza paquetes Initial, Handshake y cabeceras cortas,
serializa Initial y Handshake, y aplica protección de cabeceras y autenticación
de payload. Integra `crypto/tls.QUICConn` para producir y consumir los bytes
TLS que viajan en frames CRYPTO y derivar claves de tráfico.

Las pruebas incluyen los vectores Server Initial y ChaCha20 de RFC 9001,
la reconstrucción del número de paquete de RFC 9000 y un handshake TLS 1.3
en memoria con certificado verificado y ALPN `h3`. La prueba usa paquetes
protegidos para transportar CRYPTO y comprueba las claves de aplicación.

El laboratorio se ejecuta con `go test ./internal/quiclab`. La prueba UDP usa
dos sockets reales de loopback y TLS con un certificado verificado. Cada
ejecución admite un handshake con plazo máximo de cinco segundos, fija la
dirección del par y valida la del cliente cuando recibe un paquete Handshake
autenticado. Antes de validarla, el servidor limita los bytes enviados a tres
veces los recibidos. Se comprueban los parámetros de transporte compatibles
y sus identificadores de conexión. CRYPTO se reensambla por nivel, con un
límite de 64 KiB por nivel y detección de solapamientos contradictorios.

El listener HTTP/3 sigue usando `quic-go`. El laboratorio admite una conexión
por socket, sin Retry, migración, ACK, retransmisión ni recuperación ante
pérdidas. Los paquetes Handshake que llegan antes de disponer de sus claves
se descartan. Siguen pendientes el ciclo completo de conexión, la actualización
de claves, los streams y el control de congestión.
