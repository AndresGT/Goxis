# `log`

Logger concurrente para Goxis, basado en el patrón de GoKit. Permite filtrar por severidad, escribir registros de texto o JSON y colorear el nivel en las salidas de texto.

## Instalación

```go
import "github.com/AndresGT/Goxis/log"
```

## Uso rápido

La instancia global escribe en `stdout` por defecto:

```go
log.Info("Servidor iniciado")
log.Warn("Uso de memoria elevado")
log.Error("No se pudo conectar")
log.Success("Usuario autenticado")
log.InfoWithFields("usuario creado", map[string]any{
	"user_id": "usr_123",
	"email":   "ana@example.com",
})
```

También se puede crear una instancia y pasar el destino desde la aplicación. Cualquier `io.Writer` es válido; el paquete no crea ni administra archivos.

```go
var output bytes.Buffer
logger := log.New(
	log.WithWriter(&output),
	log.WithLevel(log.DebugLevel),
	log.WithColor(false),
)
logger.Debug("Este mensaje va al writer elegido por la aplicación")
```

Si no se pasa `WithWriter`, la instancia usa `stdout`.

## Niveles

| Nivel | Uso |
| --- | --- |
| `Trace` | Diagnóstico detallado |
| `Debug` | Depuración |
| `Info` | Eventos habituales |
| `Success` | Operación completada correctamente |
| `Warn` | Situación que merece atención |
| `Error` | Operación fallida |
| `Fatal` | Registra el mensaje y termina el proceso con código 1 |
| `Panic` | Registra el mensaje y ejecuta `panic` |

Cada nivel tiene un color ANSI propio en formato texto. Se puede desactivar con `WithColor(false)`. El formato JSON no incluye secuencias de color para seguir siendo JSON válido.

```go
logger := log.New(log.WithLevel(log.WarnLevel))
logger.Info("se filtra")
logger.Warn("se imprime")
logger.Errorf("falló la solicitud %d", 42)
```

## Formato JSON y campos

```go
logger := log.New(log.WithFormat(log.FormatJSON))
logger.InfoWithFields("solicitud procesada", map[string]any{
	"request_id": "req-42",
	"status":     200,
})
```

Cada línea JSON incluye `level`, `message`, `time` cuando está habilitado y,
si existen, `fields`. `WithTimeFormat("")` omite la propiedad `time`; no la
sustituye por una cadena vacía. Con timestamps habilitados, JSON conserva la
representación de `time.Time` (RFC3339 con precisión fraccionaria).

Si los campos no pueden serializarse (incluidos errores o pánicos de un
`MarshalJSON` personalizado), el formateador conserva nivel, mensaje y fecha
válida, omite **todos** los campos y añade
`"serialization_error":"record serialization failed"`. Nunca incluye el valor
rechazado, el texto del error ni el contenido del pánico. También omite una fecha
que no pueda serializarse. El fallback se genera con `encoding/json`.

Esto no redacta secretos que la aplicación haya incluido en el mensaje o en
campos válidos. El formateador produce JSON válido, pero un writer que falle o
escriba parcialmente puede truncar el registro.

## Opciones

- `WithLevel(level)`: nivel mínimo que se imprime. El valor predeterminado es `Info`.
- `WithWriter(writer)`: destino que proporciona la aplicación. El predeterminado es `os.Stdout`.
- `WithColor(enabled)`: activa o desactiva los colores de texto. Activado por defecto.
- `WithFormat(format)`: usa `FormatText` (predeterminado) o `FormatJSON`.
- `WithTimeFormat(layout)`: aplica el layout al texto normal. Un layout vacío
  omite el timestamp en texto, access logs y JSON. Sin esta opción se mantienen
  los formatos predeterminados. JSON conserva su formato temporal estándar;
  los access logs de texto conservan `2006/01/02 - 15:04:05` cuando la fecha
  está habilitada, incluso con un layout personalizado.

Las funciones globales (`Info`, `Warn`, etc.) usan `GetDefault()`. Reemplaza el logger global una sola vez durante el arranque para establecer la política de todo el proceso. Por ejemplo, restringe los logs de producción a warnings/errors y envíalos a stderr:

```go
log.SetDefault(log.New(
	log.WithLevel(log.WarnLevel),
	log.WithWriter(os.Stderr),
	log.WithColor(false),
))
```

La instancia global es compartida por todos los paquetes que usen funciones de paquete. Evita cambiarla por request o por tenant. Para un subsistema que necesita su propio destino, formato o umbral, crea un `*log.Logger` independiente y pásalo como dependencia:

```go
auditLogger := log.New(
	log.WithLevel(log.DebugLevel),
	log.WithWriter(auditWriter),
	log.WithFormat(log.FormatJSON),
)
auditLogger.DebugWithFields("evento revisado", map[string]any{"event_id": eventID})
```

`ParseLevel` y `ParseFormat` convierten valores de configuración. Los errores `ErrInvalidLevel` y `ErrInvalidFormat` se pueden comprobar con `errors.Is`.

## Fatal y Panic

`Fatal` y `Log(LevelFatal, ...)` intentan escribir el mensaje aunque el nivel
mínimo sea `PANIC`, y después terminan con código 1. `Panic` y
`Log(LevelPanic, ...)` intentan escribir y después ejecutan `panic(message)`.
Las acciones terminales no dependen del filtrado ni de errores normales del
writer. Un receptor `*Logger` nil no escribe, pero también realiza estas acciones
terminales. Los otros niveles conservan el comportamiento de no hacer nada
sobre un receptor nil.

Ante un pánico de un writer, se libera el mutex antes de propagarlo. En una
llamada terminal, `Fatal` ejecuta la terminación y `Panic` conserva el pánico
solicitado por el llamador. Un writer bloqueado puede impedir llegar a esa
acción: el logging sigue siendo síncrono. El hook de terminación es privado y
se sustituye únicamente en pruebas no paralelas; no se incorpora una API nueva
de terminación.

## Access logs y filtrado

`HTTPRequest` y `HTTPRequestWithID`, globales o de instancia, respetan el nivel
mínimo antes de formatear o escribir en cualquiera de sus destinos:

| Status HTTP | Nivel |
| --- | --- |
| Menor de 300 | SUCCESS |
| 300–399 | INFO |
| 400–499 | WARN |
| Desde 500 | ERROR |

Por ejemplo, con mínimo `ERROR` se omiten los access logs de respuestas 200.
El cambio afecta también a los destinos conectados con `AddWriter`, incluido el
buffer del panel. Los campos JSON y request ID mantienen sus nombres y valores.
Con fecha habilitada se conserva el formato textual histórico.

## Construir errores sin registrarlos

`NewError(message string) error` crea un error nuevo; dos errores con el mismo
mensaje no tienen la misma identidad. `WrapError(message string, err error) error`
añade contexto usando `%w`, conserva la causa para `errors.Is` y `errors.As` y
**devuelve nil si la causa es nil**. Un mensaje vacío es válido.
Ninguna función registra, consulta el logger global ni modifica estado compartido.
Son alternativas de conveniencia a `errors.New` y `fmt.Errorf`; no añaden tipos
de error propios ni reemplazan las funciones estándar de inspección.

```go
cause := log.NewError("DB_URL no está configurada")
err := log.WrapError("iniciar servicio", cause)
// errors.Is(err, cause) == true
// Registra una sola vez en la capa que finalmente gestiona el error:
log.Error(err.Error())
```

## Destinos y concurrencia

La escritura y el registro/desconexión de destinos se sincronizan con el mutex
de cada instancia. `AddWriter` devuelve una desconexión idempotente. Un destino
lento retrasa a los demás y las llamadas concurrentes sobre ese logger.
Un writer o callback de `RingBuffer` **no debe volver a registrar ni añadir o
retirar destinos en el mismo logger durante Write**: provoca bloqueo por
reentrada. El callback sí puede consultar el propio buffer, cuyo mutex ya se
liberó, pero todavía puede estar dentro de la escritura bloqueada del logger.

No modifiques mapas, slices u objetos de campos mientras una llamada los
serializa. Si compartes un writer entre instancias distintas, el writer debe
sincronizarse por su cuenta. La configuración se aplica al construir el logger;
las opciones personalizadas no deben retener el puntero Config para mutarlo
concurrentemente.

Los errores de escritura siguen notificándose por stderr, sin cambiar las
firmas públicas ni devolver `ErrWriteFailed`. Un pánico de writer interrumpe los
destinos restantes del registro actual; liberar el mutex permite llamadas
posteriores, pero no reintenta ni duplica el registro.

## Validación y rendimiento

Las pruebas cubren acciones terminales, JSON, filtrado HTTP, timestamps, helpers,
destinos, logger global y RingBuffer. Los ejemplos ejecutables del paquete
muestran construcción de errores y JSON sin fecha.

```sh
go test ./...
go test -race ./...
go vet ./...
go build ./...
go test ./log -run '^$' -bench BenchmarkLogger -benchmem -benchtime=200ms -count=5 -cpu=4
```

Consulta [BENCHMARKS.md](BENCHMARKS.md) para la comparación de esta fase.
