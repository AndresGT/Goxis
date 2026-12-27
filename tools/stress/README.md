# Prueba de estrés

Arranca un servidor Goxis y lo somete a carga por HTTP/1.1, HTTP/2 y HTTP/3.
Comprueba el contenido de cada respuesta y termina con código 1 si algo falla.

```sh
cd tools/stress/client
go run .                                  # todos los escenarios
go run . -run chaos,shutdown -race        # algunos, con detector de carreras
go run . -run soak -soak 1h               # carga sostenida para buscar fugas
```

| Escenario | Qué exige |
| --- | --- |
| `throughput` | Ningún error. Mide cada protocolo por separado. |
| `overload` | Con los límites por defecto, solo 200 o 503, y recuperación total después. |
| `ratelimit` | Exactamente 1000 solicitudes admitidas entre todos los protocolos. |
| `loss` | HTTP/3 completa todo con 0, 1 y 5 % de pérdida y 20 ms de ida y vuelta. |
| `chaos` | Los clientes sanos no notan cortes, datos inválidos ni pánicos de otros. |
| `soak` | Ningún error y memoria estable con conexiones de larga duración. |
| `shutdown` | Cierre ordenado con tráfico y ninguna respuesta cortada. |

`-d` cambia la duración de cada carga. Usa Linux o macOS y los puertos locales
19080, 19443 y 19999. No expongas el servidor de prueba: entrega tokens y datos
internos sin autenticación.

En `overload`, HTTP/2 puede mostrar esperas de varios segundos: el servidor
rechaza el stream y el cliente de Go reintenta cada vez más tarde.

Las velocidades solo sirven para comparar versiones en la misma máquina, porque
cliente y servidor comparten CPU. En Linux, comprueba antes el reloj:

```sh
cat /sys/devices/system/clocksource/clocksource0/current_clocksource
```

Con `hpet` o `acpi_pm` leer la hora es decenas de veces más lento que con `tsc`,
y todas las cifras bajan, sobre todo las de HTTP/3.

El cliente es un módulo aparte: `quic-go` no llega a las dependencias de Goxis.
