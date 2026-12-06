# Demo del motor nativo

Desde la raíz:

```sh
go run ./examples/enginedemo
curl --http1.1 http://127.0.0.1:8081/health
curl --http1.1 --data-binary 'hola' http://127.0.0.1:8081/echo
```

Configura `GOXIS_ENGINE_ADDR` para otra dirección. Usa Ctrl+C para el cierre
ordenado. Este ejemplo sirve con `engine.Server`, sin net/http ni el servidor
legacy de app. Solo ofrece health, echo y respuesta 404; no autentica ni habilita
el panel. Consulta [engine/README.md](../../engine/README.md) para límites y
restricciones de esta implementación experimental.

El demo inicia por HTTP/1.1 sobre TCP. La configuración con TLS, QUIC y Alt-Svc
está en la [guía de HTTP/3](../../engine/README.md#http3-sobre-udp).
