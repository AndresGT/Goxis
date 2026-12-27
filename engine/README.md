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
| Escritura sin avance | 10 s |
| Conexión persistente inactiva | 60 s |

En HTTP/1.1 y HTTP/3, el plazo de escritura se renueva mientras el transporte
acepta datos del cuerpo. Cada escritura tiene además un máximo total, igual al
plazo más el tiempo que requiere su tamaño a 32 KiB/s, para que un cliente muy
lento no retenga un handler. En HTTP/2, la espera de crédito para enviar el
cuerpo se limita con el plazo del handler.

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
`ServeNegotiatedTLS` añade ALPN `h2` para clientes TLS 1.3 y conserva HTTP/1.1 como alternativa. Los listeners de TCP y UDP se configuran por separado a nivel de motor.

HTTP/3 usa un listener UDP separado, con framing y ciclo de vida propios.
Ambos transportes comparten los tipos nativos de solicitud y respuesta y el
despacho de aplicación. Consulta los [límites de HTTP/2](#http2-nativo).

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

Para activar HTTP/3 junto con HTTPS por TCP, usa
[`app.RunTLS`](../app/README.md#https-sobre-tcp-y-http3-sobre-udp). Si gestionas
los listeners por separado, usa `ServeNegotiatedTLS` para HTTP/2 y HTTP/1.1 o
`ServeTLS` para HTTP/1.1 sobre TLS, y ejecuta `RunHTTP3` en paralelo.
`app.Run` sirve HTTP sin TLS. Si usas directamente el motor, configura
`engine.Config.HTTP3Port` para emitir Alt-Svc.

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

HTTP/3 usa QUIC y QPACK propios. Las solicitudes pueden usar la tabla dinámica,
con un máximo de 4096 bytes y cuatro streams bloqueados por conexión. La
configuración de cabeceras y concurrencia puede reducir esos máximos. Un
stream bloqueado comparte el plazo de lectura de cabeceras. Las respuestas pueden usar referencias dinámicas si el cliente anuncia
capacidad en SETTINGS. El encoder limita su tabla a 4096 bytes, respeta el
límite de streams bloqueados del cliente y usa literales si no puede
referenciar una entrada. Cookies y credenciales quedan fuera de la tabla. 0-RTT, WebTransport y trailers quedan fuera del soporte actual.


### Verificación en navegador

Esta prueba usa `ServeTLS` para verificar el retorno a HTTP/1.1. Con
`RunTLS`, el retorno verificado fue a HTTP/2. Consulta la
[prueba de RunTLS](../app/README.md#verificar-la-negociación-de-runtls).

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
| QUIC v1 sobre UDP | El listener usa el transporte QUIC propio para handshake, protección de paquetes, recuperación, congestión y streams. |
| QPACK | Goxis implementa la tabla estática y las representaciones literales del RFC 9204. Reutiliza el códec Huffman de HPACK. La recepción de solicitudes admite referencias dinámicas y envía confirmaciones o cancelaciones por el stream del decoder. |

QUIC v1, TLS 1.3 y la capa HTTP/3 existente bastan como objetivo inicial de
interoperabilidad. QUIC v2, 0-RTT, las extensiones QUIC DATAGRAM y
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

El laboratorio de handshake admite una conexión
por socket, con ACK separados para Initial y Handshake. Cada extremo retransmite los
fragmentos CRYPTO pendientes con números de paquete nuevos al detectar que el mayor número confirmado supera al del
paquete pendiente por al menos tres o al vencer el temporizador de sonda (PTO).
El PTO parte de un RTT inicial de 333 ms y se recalcula con el RTT suavizado
y su variación. Los espacios Initial y Handshake mantienen sus propios
paquetes pendientes y comparten el estimador de RTT de la conexión. Una
sonda sin confirmación produce retroceso exponencial.
Los paquetes Handshake que llegan antes de disponer de sus claves se
descartan y se recuperan por retransmisión. Ambos extremos mantienen el
socket disponible brevemente tras confirmar su vuelo Handshake para responder
a retransmisiones tardías.

La prueba de loopback descarta el primer Initial del cliente y un paquete
Handshake con CRYPTO, y entrega un Handshake del servidor antes de su Initial.
El relé además alterna retardos de 8, 32 y 16 ms. El laboratorio envía ACK
individuales y sondea con un fragmento CRYPTO. El umbral temporal usa 9/8 del mayor RTT entre el último y el suavizado,
con un mínimo de 1 ms. Se aplica a paquetes anteriores al mayor confirmado
en su espacio. El laboratorio comparte entre ambos espacios una ventana
tipo NewReno, con arranque lento, crecimiento aditivo y reducción una vez
por episodio de recuperación. Una sonda PTO puede superar la ventana,
sujeta al límite de amplificación.

El *pacing* programa los envíos CRYPTO según bytes, RTT y ventana. La
congestión persistente reduce la ventana al mínimo cuando una secuencia de
pérdidas sin ACK intermedio abarca tres PTO base. En Linux los sockets leen
las marcas IP ECN y los ACK_ECN confirman CE. La señal CE reduce la ventana
y la validación fallida desactiva el marcado para esa conexión. En otras
plataformas el laboratorio continúa sin marcar ECN.

La vista Rendimiento muestra los contadores de las sesiones de laboratorio
ejecutadas en el mismo proceso del panel, además del RTT, la ventana y los
bytes en vuelo de la última sesión que terminó. Ejecutar `go test` hace las
mediciones en otro proceso. Queda pendiente Retry. La actualización de claves
está disponible en el [transporte de `app.RunTLS`](#quic-propio-en-appruntls).


#### Streams 1-RTT de laboratorio

`RunUDPStreams` intercambia mensajes completos con FIN en streams
bidireccionales y unidireccionales. Los paquetes 1-RTT tienen su propio
espacio de números y reutilizan el ACK, la recuperación y la ventana de
congestión del laboratorio. El receptor reensambla por offset y entrega
cuando están presentes todos los bytes hasta el tamaño final.

Cada extremo anuncia crédito inicial para cuatro streams por tipo, 16 KiB
por dirección de stream y 32 KiB acumulados por conexión. El emisor respeta
los límites negociados y el receptor valida dirección, tamaño final y
consumo acumulado, incluidos huecos de offsets. El laboratorio amplía crédito
con MAX_DATA, MAX_STREAM_DATA y MAX_STREAMS. Las escrituras esperan crédito
y se reanudan al recibir incrementos. STOP_SENDING cancela una dirección y
provoca RESET_STREAM con el tamaño final establecido. El receptor contabiliza
ese tamaño y libera el crédito correspondiente.

El perfil limita cada dirección a 64 KiB, la conexión a 256 KiB y el total
acumulado a 16 streams de cada tipo por iniciador. Entrega mensajes completos
con FIN mediante callbacks y permite solicitar STOP_SENDING al recibir datos.
Los frames de control usan ACK y recuperación 1-RTT.

`go test ./internal/quiclab -run 'TestUDPStream|TestUDPDynamic|TestStreamFlow'`
cubre el intercambio UDP, pérdida 1-RTT, ampliación de crédito y cancelación.



#### Lectura y escritura incrementales

`StreamExchange.Produce` solicita fragmentos de hasta 900 bytes a la
aplicación cuando ambas ventanas de envío tienen crédito. `Consume` recibe
hasta 4 KiB contiguos por llamada y devuelve cuántos bytes aceptó. Una
devolución de cero pausa el consumo y conserva el crédito pendiente. Los
callbacks deben retornar pronto y el laboratorio los vuelve a consultar
desde su ciclo UDP, aproximadamente cada milisegundo. Los ACK siguen
procesándose durante la pausa. El perfil conserva los topes acumulados
y un plazo de espera acotado tras completar las escrituras. El callback
histórico `Receive` sigue disponible para intercambios de mensajes completos.

`go test ./internal/quiclab -run TestUDPIncrementalSlowReader` comprueba
que el productor se detiene en el límite inicial mientras el consumidor
está pausado y que luego recibe los 48 000 bytes en orden.

#### Prueba HTTP/3 sobre QUIC propio

`go test ./engine -run TestNativeHTTP3OverLabQUIC -v` abre dos sockets UDP
de loopback, negocia TLS y ALPN h3 y envía una solicitud POST con frames
HEADERS y DATA. El puente de laboratorio usa el parser, middleware y
serializador HTTP/3 del motor y devuelve la respuesta por el mismo stream.

El puente procesa una solicitud completa tras FIN y limita la respuesta
codificada a 64 KiB. El perfil de prueba usa QPACK estático y cubre el
stream de solicitud y un stream de control unidireccional por extremo.
SETTINGS abre el stream de control. Al señalar el cierre de laboratorio,
GOAWAY anuncia el límite de IDs, se rechazan solicitudes nuevas y se
espera la respuesta activa y sus ACK. El contexto fija el límite total
de la sesión. El laboratorio procesa handlers concurrentes hasta
`MaxConcurrentRequests`, con un máximo de 16 en este perfil. El stream de
control sigue abierto durante el drenaje. Las solicitudes se admiten una
vez recibido su FIN. La prueba con el cliente propio mantiene tres handlers
activos, rechaza otro stream tras GOAWAY y libera las respuestas por turnos
para verificar que la sesión espere por todas.


### Interoperabilidad con curl y listener experimental

`Server.ServeHTTP3Lab` admite un socket UDP de loopback y una configuración
TLS. Cerrar su canal de apagado inicia GOAWAY. El listener comparte un socket entre hasta 16 sesiones de laboratorio,
según MaxConnections. Cada sesión conserva su plazo máximo de cinco segundos.
El despacho usa el ID de destino y la dirección de origen. Usa `ServeHTTP3` para el transporte predeterminado.

Ejecuta `go test ./engine -run 'TestCurlHTTP3OverLabQUIC|TestNativeHTTP3OverLabQUIC' -v`.
La primera prueba usa curl con HTTP/3 y verifica el certificado y la respuesta
mientras se inicia el drenaje. La segunda lee GOAWAY explícitamente y comprueba
el rechazo de nuevas solicitudes y la entrega de las respuestas activas.

### HTTP/2 nativo

El codec interno lee y escribe frames binarios de RFC 9113 y valida el tamaño
antes de reservar memoria. `Server.ServeHTTP2Lab` acepta una conexión TCP
en loopback, negocia ALPN `h2` sobre TLS 1.3 y admite varios streams concurrentes.
El laboratorio valida el prefacio, intercambia SETTINGS/ACK y responde PING.
La cancelación después del prefacio envía GOAWAY. El método cierra el
listener que recibe.

El perfil decodifica HPACK con `golang.org/x/net/http2/hpack`, ya disponible
en el proyecto, y admite HEADERS, CONTINUATION y DATA. Despacha al handler
nativo y escribe la respuesta con HEADERS y DATA, respetando las ventanas
de envío de conexión y stream. Los límites de cabeceras y cuerpo de Goxis
también se aplican aquí. El laboratorio recibe el cuerpo completo en memoria por defecto.
La respuesta se acumula hasta `Flush` o hasta que retorna el handler.
Tras `Flush`, cada `Write` entrega fragmentos de hasta 16 KiB al escritor
multiplexado y espera su envío según el crédito disponible. El resto de los
streams conserva su capacidad de avanzar mientras haya crédito de conexión. El máximo simultáneo se anuncia por SETTINGS y se limita a 16 en laboratorio.
Un stream sin crédito puede esperar mientras otros transmiten DATA. El perfil admite trailers de solicitud y respuesta mediante HEADERS finales.
HTTP/1.1 y HTTP/3 conservan sus listeners.

`go test ./engine -run 'TestHTTP2LabTLSSettings|TestHTTP2LabCurlRequest|TestHTTP2LabMultiplexesFlowControl' -v`
verifica los frames de control y, con un curl compatible, un POST de 80 KiB
con su respuesta sobre TCP/TLS y certificado verificado.


Activa `engine.Config.HTTP2StreamRequestBody` al crear el servidor de
laboratorio y lee el cuerpo con `ctx.Request.BodyReader()`. El handler
empieza tras HEADERS y `Request.Body` queda vacío en ese modo. Los DATA
quedan limitados por las ventanas de recepción y `MaxBodyBytes`. Cada
lectura devuelve crédito a la conexión y al stream si sigue abierto.
Al cerrar o cancelar un stream se devuelve a la conexión el crédito
de los bytes descartados. Los handlers que requieren `Request.Body`
pueden seguir usando el modo en memoria.

La prueba `TestHTTP2LabSlowRequestReader` abre dos streams sobre la
misma conexión TLS y verifica que el lento recibe crédito al leer
mientras el otro completa su respuesta.


En HTTP/2, los trailers de solicitud están disponibles en `Request.Trailer`
después de que `BodyReader` devuelve EOF. En modo en memoria están listos
al entrar al handler. Usa `Response.SetTrailer(nombre, valor)` para añadir
un trailer de respuesta, incluso después de `Flush`. El motor lo envía
en HEADERS finales con END_STREAM y aplica los límites de cabeceras.

`ServeNegotiatedTLS` ofrece HTTP/2 para TLS 1.3 y HTTP/1.1 como
alternativa. Usa `Shutdown` para enviar GOAWAY y completar los streams
admitidos. Durante el drenaje, los streams nuevos reciben REFUSED_STREAM
mientras la conexión siga abierta. `Close` fuerza el cierre.
`ServeHTTP2LabGraceful` permite probar el drenaje con un canal de apagado
separado del contexto. HTTP/2 conserva el alcance acotado de este motor.


`go test ./engine -run TestCurlHTTP3LabSharedUDPPort -v` verifica dos clientes
curl concurrentes sobre el mismo puerto. Tras salir el primero, el segundo
completa su respuesta y reutiliza su conexión para otra petición HTTP/3.

El listener QUIC propio anuncia IDs alternativos con NEW_CONNECTION_ID y
registra cada ID en el socket compartido antes de anunciarlo. Las sesiones
pueden cambiar el destino de paquetes 1-RTT. RETIRE_CONNECTION_ID quita
el ID retirado del despacho y genera un sustituto dentro del límite del
laboratorio. El laboratorio admite cambios del puerto UDP del par dentro de la misma IP
de loopback. Un paquete 1-RTT autenticado abre una ruta candidata. El
servidor envía PATH_CHALLENGE con un token aleatorio, bajo un presupuesto
de amplificación por ruta, y cambia el destino al recibir el
PATH_RESPONSE coincidente desde el puerto candidato. La prueba
`TestUDPPortRebindingPreservesSession` cambia el puerto mediante un relé
y comprueba que el segundo intercambio usa la misma sesión.
La migración entre IP y la validación general de rutas siguen pendientes.
Stateless Reset está disponible en el [transporte de `app.RunTLS`](#quic-propio-en-appruntls).

`go test ./internal/quiclab -run 'TestConnectionID|TestRetiredCID' -v`
comprueba el retiro con dos clientes en un puerto UDP y verifica que el
ID retirado salga del registro. La prueba de curl comprueba la
interoperabilidad del listener con la rotación habilitada.

### QUIC propio en `app.RunTLS`

`WithHTTP3Advertisement(puertoUDP)` activa HTTP/3 con el transporte QUIC
propio y anuncia el puerto en `Alt-Svc`. HTTP/1.1 y HTTP/2 se negocian sobre
TCP/TLS. `WithExperimentalNativeQUIC()` se conserva por compatibilidad de
código fuente y ya no es necesaria. `ServeHTTP3` requiere un socket
`*net.UDPConn`.

El adaptador entrega bytes conforme la aplicación lee y limita la cola de
escritura por stream. Los deadlines desbloquean operaciones pendientes y la
cancelación se traduce en STOP_SENDING o RESET_STREAM. Una vez completado el
handshake, la conexión usa el timeout de inactividad. Al apagar, `app.RunTLS`
concede hasta dos segundos para enviar GOAWAY y drenar.

La ventana de recepción es de 256 KiB por stream y 512 KiB por conexión. Acota
los datos sin leer que se guardan y la velocidad de subida, que no supera una
ventana por cada ida y vuelta.

El listener respeta `MaxConnections`. Los streams reutilizan crédito al
terminar y el reensamblado descarta los bytes ya consumidos. El historial
reciente de paquetes usa 4096 entradas por espacio para detectar duplicados
sin conservar todos los paquetes de una sesión. Permanecen los límites HTTP
de cuerpo, respuesta, handler e inactividad. QUIC actualiza las claves 1-RTT
antes del límite de 2²³ paquetes cifrados por generación y conserva las
claves de lectura anteriores durante tres PTO para admitir reordenamiento.
HTTP/3 sigue almacenando el cuerpo de la solicitud antes de invocar el handler.

El listener genera tokens de Stateless Reset con una clave
aleatoria por listener. Responde a paquetes cortos sin sesión con un datagrama
más pequeño y reconoce los tokens de IDs activos anunciados por el cliente.
Los tokens dejan de ser válidos al reiniciar el listener. El cierre HTTP/3
envía GOAWAY y permite completar solicitudes activas. El cierre QUIC local
envía CONNECTION_CLOSE y puede repetirlo ante tráfico autenticado. Al recibir
un cierre o un reset, el transporte drena sin responder durante tres PTO,
salvo si termina antes la vida del socket.
