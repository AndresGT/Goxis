# Medición inicial del motor nativo

Linux amd64, AMD Ryzen 5 7520U, Go 1.27.4. Tres muestras por caso,
GOMAXPROCS=2 durante el benchmark. Medianas locales; no se afirma significancia
estadística ni superioridad frente al transporte anterior.

```sh
go test ./engine -run '^$' -bench . -benchmem -benchtime=200ms -count=3 -cpu=2
```

| Caso | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| BenchmarkReadRequest/get-2 | 1668 | 1016 | 16 |
| BenchmarkReadRequest/body-2 | 2112 | 1104 | 22 |
| BenchmarkReadRequest/chunked-2 | 2549 | 1192 | 28 |
| BenchmarkResponse-2 | 10510 | 1488 | 21 |
| BenchmarkNativeRoundTrip-2 | 61779 | 3037 | 50 |

ReadRequest mide solo parsing/framing de entradas en memoria. Response mide
serialización a un destino descartable. NativeRoundTrip mide cliente y servidor
sobre una conexión TCP persistente en loopback, con generación de request ID,
contexto y respuesta. No representa carga de negocio, TLS, bases de datos,
uploads grandes, proxies ni el coste del panel legacy. Las muestras están
expuestas a variaciones de carga y frecuencia de CPU del equipo.

FuzzRequestParser se ejecutó durante 10 segundos con dos workers sobre el código
final: 41.443 ejecuciones y ningún fallo. Se ejecutó también una campaña anterior
con 88.440 ejecuciones antes del último ajuste de semántica HEAD/Transfer-Encoding.
Las pruebas sobre sockets, TLS y concurrencia pasaron con -race; el cliente curl
verificó GET, HEAD, POST con Content-Length y POST chunked. Un cliente Python
ejecutó 72 solicitudes con ocho workers y conexiones persistentes.

La batería local no certifica cumplimiento RFC completo ni seguridad de producción.
