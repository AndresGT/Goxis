# `app` — núcleo de Goxis

El paquete se importa como `goxis` y contiene la aplicación HTTP, registro de rutas, grupos, contexto, middleware de handler, políticas de acceso, rate limit y colas por ruta. Usa el motor HTTP/1.1 propio de Goxis.

## Crear e iniciar una aplicación

Inicializa el `App` y los grupos de rutas fuera de `main`; `Run` queda como arranque del servidor:

```go
func InitRoutes() (*goxis.App, error) {
    app := goxis.New()
    api := app.Group("/api/v1")
    if err := RegisterUserRoutes(api); err != nil { return nil, err }
    return app, nil
}

func main() {
    app, err := InitRoutes()
    if err != nil { log.Fatal(err) }
    log.Fatal(app.Run(":8080"))
}
```

Cada módulo registra sus endpoints en un grupo asignado:

```go
func RegisterUserRoutes(api *goxis.Group) error {
    users := api.Group("/users")
    return users.RegisterRoutes([]goxis.Route{
        {Method: goxis.GET, Path: "/", Handler: listUsers},
        {Method: goxis.GET, Path: "/:id", Handler: getUser},
    })
}
```

El registro valida method/path/handler y duplicados antes de agregar el lote. Los paths dinámicos aceptan `:id` o `{id}`; dentro del handler se leen con `ctx.Param("id")`. Respuestas comunes: `ctx.JSON`, `ctx.Text` y `ctx.Request`.

## Políticas globales, de grupo y de ruta

`WithAuthorizer` se aplica a toda la aplicación. Roles y permisos se heredan desde grupos; los requisitos heredados no se eliminan en un grupo hijo:

```go
app := goxis.New(goxis.WithAuthorizer(rbac))
api := app.Group("/api/v1")
admin := api.Group("/admin", goxis.WithRoles("admin"), goxis.WithPermissions("reports:read"))
```

También puedes aplicar el control a una sola ruta. `Protected` exige identidad; `Roles`, `Permission` y `Permissions` requieren autorización y hacen que la ruta sea protegida automáticamente:

```go
return api.RegisterRoutes([]goxis.Route{
    {Method: goxis.GET, Path: "/public", Handler: publicHandler, RateLimit: 20},
    {Method: goxis.GET, Path: "/profile", Handler: profileHandler, Protected: true},
    {Method: goxis.DELETE, Path: "/users/:id", Handler: deleteUser,
        Roles: []string{"admin"}, Permission: "users", RateLimit: 5},
})
```

El método HTTP compone `Permission` con la acción (`users:read`, `users:create`, `users:edit`, `users:delete`). El `Authorizer` del middleware valida el token antes del handler; 401 significa identidad ausente/no válida y 403 una identidad sin el rol/grant requerido. Consulta [middleware](../middleware/README.md) para grants y claims.

## Limitación de solicitudes y colas

Cada ruta puede fijar controles propios:

```go
{Method: goxis.POST, Path: "/reports", Handler: generateReport,
    Protected: true, MaxConcurrent: 2, QueueLimit: 8, RateLimit: 10}
```

`RateLimit` limita solicitudes por usuario autenticado por minuto y ruta cuando el `Authorizer` implementa `IdentityAuthenticator`; si no hay una identidad verificada, usa la IP del cliente. `middleware.RBAC` valida el access token antes de consumir el cupo y deja `Claims.UserID` disponible en `Context.Identity()`. Los tokens sin validar y los refresh tokens no se usan como identidad. `MaxConcurrent` limita handlers en ejecución; `QueueLimit` limita los que esperan. Al llenarse la cola se responde 503 y al superar rate limit, 429. Por defecto estos contadores viven en memoria, por ruta y por instancia.

### Rate limit compartido entre instancias

Con varias instancias, configura un almacén común. Goxis incluye uno para Redis
que no añade dependencias; para otro backend implementa `goxis.RateLimitStore`:

```go
limits, err := goxis.NewRedisRateLimitStore(
    func(ctx context.Context, script string, keys []string, args ...any) (any, error) {
        return redisClient.Eval(ctx, script, keys, args...).Result()
    },
    "goxis:production:ratelimit", // un prefijo distinto por aplicación
)
if err != nil { return err }
app := goxis.New(goxis.WithRateLimitStore(limits))
```

- Las rutas no cambian: `RateLimit` pasa a ser el total de todas las instancias.
- Cada solicitud a una ruta con `RateLimit` hace una consulta a Redis.
- Si Redis falla, cada instancia usa sus contadores locales, avisa en el log y
  vuelve a intentarlo a los 5 segundos. El tráfico sigue limitado, pero por instancia.
- El contexto de cada consulta vence a los 500 ms. Comprueba que tu cliente lo
  respeta; en go-redis requiere `ContextTimeoutEnabled: true`.
- `MaxConcurrent` y `QueueLimit` siguen siendo por instancia: protegen los recursos
  de cada proceso.

El panel administrativo incluye la vista **Colas**, que muestra handlers activos, solicitudes en espera, rechazos por cola llena y cancelaciones mientras esperan. También conserva hasta 100 fallos por ruta con motivo, IP, URL saneada y Request ID. `queue_full` corresponde a una respuesta 503; `request_canceled_while_waiting` indica que el cliente cerró la solicitud antes de ser admitido. Esta vista se actualiza por SSE y los datos son volátiles: se reinician con el proceso.

Los handlers y middlewares deben devolver errores centinela (`ErrUnauthenticated`, `ErrForbidden`, etc.) en lugar de escribir la respuesta de error directamente. El core los traduce a JSON con la forma estable `{"error":"unauthorized"}` y sus códigos HTTP correspondientes. Las respuestas de error de rutas, del panel, rate limit, cola llena y errores internos usan la misma forma.

Un `Authorizer` personalizado puede habilitar límites por usuario implementando también:

```go
type IdentityAuthenticator interface {
    Authenticate(ctx *goxis.Context) error // valida y llama ctx.SetAuthenticatedIdentity(userID)
}
```

La IP se obtiene de `RemoteAddr`; Goxis no confía en `X-Forwarded-For` sin configuración explícita de proxy confiable.

## Middleware de aplicación

`app.Use` agrega middleware que recibe un `*goxis.Context`; `goxis.WithMiddleware(...)` lo agrega a un grupo. CORS se registra con `middleware.CORS(config)(app)`. CORS se documenta en [middleware/README.md](../middleware/README.md).

## Servidor

`app.Run(":8080")` inicia el listener con timeouts y límites de cabecera seguros. Ajusta esos valores con `WithHTTPServerConfig`; cero selecciona los límites predeterminados del motor.

| Campo | `goxis.New()` | Efecto |
| --- | --- | --- |
| `HandlerTimeout` | 30 s | Cancela el contexto del handler. También limita SSE y, en HTTP/2, el envío del cuerpo. |
| `MaxBodyBytes` | 1 MiB | Cuerpo de cada solicitud. |
| `MaxResponseBytes` | 8 MiB | Total de cada respuesta, incluido el streaming. |
| `MaxConcurrentRequests` | 64 | Handlers simultáneos. En HTTP/2 hay además un máximo de 16 por conexión y en HTTP/3, de 4. Al superarlo, HTTP/1.1 y HTTP/3 responden 503 y HTTP/2 rechaza el stream con `REFUSED_STREAM`, que el cliente puede reintentar. |
| `MaxConnections` | 256 | Conexiones abiertas. TCP y QUIC se cuentan por separado. |

Parte de los valores predeterminados y cambia solo lo necesario:

```go
config := goxis.DefaultHTTPServerConfig()
config.HandlerTimeout = 10 * time.Minute // streams SSE largos
config.MaxBodyBytes = 10 << 20
app := goxis.New(goxis.WithHTTPServerConfig(config))
```

Estos límites se aplican a todas las rutas. Los cuerpos se guardan en memoria:
calcula `MaxBodyBytes` junto con la concurrencia. Cada stream SSE ocupa un
handler mientras está abierto.

Usa `RunContext` para cerrar sin cortar solicitudes. Al cancelar el contexto deja
de aceptar conexiones y espera hasta diez segundos a las solicitudes activas:

```go
ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer stop()
defer app.Close()
return app.RunContext(ctx, ":8080")
```

`RunTLS` recibe el mismo tipo de contexto. `Run` no gestiona señales. Los
handlers largos, como SSE, deben terminar al cerrarse
`ctx.Request.ShutdownStarted()`. Para otro plazo, usa `NewNativeServer` y llama
a `Serve` y `Shutdown(ctx)`.

Goxis imprime al registrar rutas y escribe un access log estilo Gin con fecha, status, duración, IP, método y URI. Oculta automáticamente valores de parámetros comunes de credenciales (`token`, `access_token`, `password`, `api_key`, entre otros); evita de todos modos incluir secretos en URLs. El color del status depende de su clase HTTP y el formato JSON del logger sigue produciendo JSON estructurado.

Al inicio de cada request, Goxis genera un ID aleatorio de 128 bits, ignora cualquier `X-Request-ID` entrante y devuelve el nuevo valor en la respuesta. Está disponible en handlers con `ctx.RequestID()` y aparece como `request_id` en los access logs de texto y JSON. Puedes propagarlo a logs de servicios o auditoría para correlacionar eventos de una misma petición.

### HTTPS sobre TCP y HTTP/3 sobre UDP

Usa `RunTLS` para que los listeners compartan rutas, middleware, métricas y
panel. El certificado y la clave deben corresponder al nombre del origen.
Este ejemplo usa un contexto `ctx` cancelable e importa `crypto/tls`.

```go
cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
if err != nil {
    return err
}
app := goxis.New(goxis.WithHTTP3Advertisement(8443))
defer app.Close()
// Registra rutas y, si lo necesitas, configura el panel al crear la aplicación.
return app.RunTLS(ctx, ":8443", &tls.Config{Certificates: []tls.Certificate{cert}})
```

TCP ofrece HTTP/2 mediante ALPN con TLS 1.3 y admite HTTP/1.1. La opción
`WithHTTP3Advertisement` hace que `RunTLS` arranque también HTTP/3 con
el transporte QUIC propio y anuncie el puerto UDP público. En el ejemplo, TCP y UDP
usan el mismo número de puerto. El cliente decide cuándo intentar QUIC.

Para gestionar listeners por separado, usa `NewNativeServer` con
`ServeNegotiatedTLS` para TCP y `RunHTTP3` para UDP. `ServeTLS` sirve
HTTP/1.1 sobre TLS. La cancelación de `RunTLS` inicia el drenaje de ambos
transportes, con un plazo de diez segundos. El panel conserva el mismo
origen y su cookie al cambiar de transporte.

### Verificar la negociación de RunTLS

Con TCP y UDP activos para el mismo origen, usa un curl con HTTP/2 y HTTP/3
y un certificado confiable para ese origen. Ejecuta dos veces el siguiente
comando con la misma caché de Alt-Svc, inicialmente vacía.

```sh
curl --alt-svc alt-svc.cache --write-out '\nHTTP/%{http_version}\n' https://localhost:8443/api/health
```

La primera petición negocia HTTP/2 mediante ALPN y recibe Alt-Svc. La
siguiente puede usar HTTP/3. Para verificar el retorno, interrumpe solo
el tráfico UDP del cliente y repite con la misma caché. Usa `--http1.1`
en una petición separada para comprobar la compatibilidad con HTTP/1.1.
En el navegador, comprueba la columna **Protocolo** de la pestaña **Red**
antes y después del corte de UDP.

La prueba local de `RunTLS` obtuvo HTTP/2 → HTTP/3 → HTTP/2 con curl 8.23.0
y Zen 1.25b. Un relé en loopback descartó UDP mientras mantuvo TCP disponible.
Zen usó un perfil aislado con una CA local y la política QUIC para raíces
locales habilitada. Ambos clientes mantuvieron la validación TLS.

## Panel local de administración

Actívalo explícitamente al crear la aplicación. Se sirve en el mismo puerto que el API, por defecto en `/_goxis/admin`; el búfer de logs retiene como máximo 500 líneas recientes.

Genera el hash al iniciar configuración (no guardes la contraseña en texto plano):

```go
passwordHash, err := crypto.HashPassword(os.Getenv("GOXIS_ADMIN_PASSWORD"))
if err != nil { return err }
jwtManager, err := token.NewJWTManager(token.JWTConfig{
    SecretKey: []byte(os.Getenv("JWT_SECRET")), // al menos 32 bytes aleatorios y estable
    AccessTokenDuration: 15 * time.Minute,
})
if err != nil { return err }
app := goxis.New(
    goxis.WithAdminPanel(goxis.AdminPanelConfig{
        AdminUsername: os.Getenv("GOXIS_ADMIN_USERNAME"),
        AdminPasswordHash: passwordHash,
        TokenManager: jwtManager,
        SessionTTL: 15 * time.Minute,
        SecureCookie: os.Getenv("GOXIS_ADMIN_SECURE_COOKIE") == "true",
        LogFilePath: "logs/goxis-admin.log",
        MaxLogEntries: 1000,
        MaxMetricSamples: 4096,
    }),
)
```

La página presenta un formulario de usuario y contraseña. Después del login, Goxis emite una cookie HttpOnly, SameSite Strict y firmada mediante `security/token`; JavaScript no puede leer el token. En HTTPS directo, Goxis activa `Secure` automáticamente. Si TLS termina en un reverse proxy confiable, configura `SecureCookie: true` explícitamente; Goxis no deduce el esquema a partir de `X-Forwarded-Proto`. En desarrollo local HTTP déjalo en `false`, o el navegador no enviará la cookie. El panel recibe cambios mediante un único flujo SSE (`/api/events`), sin sondeo periódico; al reconectar, el servidor envía una instantánea actual y luego los cambios nuevos. Las APIs y el flujo validan la cookie durante la sesión. `MaxLoginAttempts` limita los fallos por IP (5 por defecto) y `LoginLockout` define la ventana y el bloqueo (15 minutos por defecto); los intentos bloqueados responden `429` y `Retry-After`. `App.Close()` libera el escritor de logs; llámalo después de detener el servidor.

La interfaz incluye resumen de tráfico de 12 minutos, estados HTTP, solicitudes totales/activas, latencia media y p95, rutas más consultadas, tabla filtrable de rutas y logs buscables. En **Rendimiento** muestra cada cinco segundos CPU lógicas, `GOMAXPROCS`, goroutines, heap, actividad del GC y límites del servidor HTTP usando el runtime estándar de Go. La memoria corresponde al proceso/runtime; no representa la RAM total del host ni el consumo porcentual de CPU. En Rutas se puede filtrar por grupo, abrir una ruta para consultar sus políticas y revisar solicitudes recientes por status, latencia, IP, URL saneada y Request ID. La página determina el estado de la cookie al servir el HTML; solo una sesión válida abre la conexión SSE. Esa única conexión entrega instantánea y actualizaciones; cambiar filtros o abrir detalles no genera peticiones adicionales. Conserva hasta 5000 solicitudes recientes del búfer configurado por `MaxMetricSamples`. Las rutas del panel se excluyen del access log y de las métricas de la API.

La tabla y el detalle muestran por separado el acceso, los roles obligatorios,
los grupos de roles donde basta uno y los permisos requeridos. El filtro de
texto admite nombres de roles y permisos. Las reglas se configuran al registrar
las rutas. Los clientes SSE de un mismo panel comparten las muestras del runtime
durante cinco segundos, sin un recolector en segundo plano.

**Mejoras sugeridas** propone acciones por ruta según los 4xx, 5xx, volumen y latencia observados en los últimos cinco minutos. La sugerencia de latencia aparece a partir de cinco muestras y un p95 de al menos 1000 ms. Su desglose toma una sola solicitud, la que ocupa el rango p95 de latencia total. **Cola** mide la espera por un turno y **handler** mide la ejecución del handler registrado. **Resto** recoge el tiempo del despacho fuera de ambos tramos. Cuando cola y handler tienen tiempos similares, el panel propone acortar el handler para liberar antes el turno. Con tráfico alto, `MaxMetricSamples` puede acortar la ventana disponible. El p95 total incluye respuestas rechazadas. Para evaluar un cambio de concurrencia, compáralo con el p95 y la espera de las solicitudes admitidas, junto con la proporción de 503. El [demo de cola](../examples/appdemo/README.md#comparar-uno-y-dos-lugares-en-cola) muestra las tres medidas con carga idéntica.

Las sugerencias evalúan cada ruta durante los últimos cinco minutos.
Los avisos de 4xx y 5xx muestran los códigos más frecuentes de la ruta
y comprobaciones concretas. **Ver ejemplo en logs** filtra los logs por
el Request ID de una solicitud representativa. Los logs son el registro
persistente y las métricas del panel usan una muestra en memoria.

`LogFilePath` habilita persistencia local con rotación (10 MiB y cinco archivos por defecto). Al reiniciar, las líneas rotadas y actuales se cargan en el búfer reciente. Protege el archivo y las credenciales con permisos adecuados; en despliegues con varias instancias usa almacenamiento compartido externo. El panel comparte el host del API; para mantenerlo local, enlaza el listener a `127.0.0.1`.

En **Rendimiento → Protocolos activos** se muestran los endpoints del
proceso, con protocolo, transporte y dirección local. Los endpoints
experimentales se identifican como **Laboratorio**. La lista usa los
listeners registrados y se actualiza con la muestra periódica de SSE.

### Migración a tipos nativos

`Context.Request` es un `*engine.Request` y su cuerpo es un `[]byte`.
`Context.Writer` implementa `goxis.ResponseWriter`, con cabeceras
`engine.Header` y errores devueltos por `WriteHeader` y `Flush`.
Los helpers `JSON`, `Text` y `RequestID` siguen disponibles.

Usa `NewNativeServer` en lugar de `NewHTTPServer` o `RunHandler`.
`Dispatch` permite ejecutar la cadena con una solicitud y respuesta nativas.
Registra wrappers de transporte con `RegisterTransportMiddleware` usando
`goxis.Middleware`. CORS y OriginGuard conservan la sintaxis de registro en App.

El panel conserva cookies y SSE. Las conexiones SSE quedan sujetas al tiempo
del handler y al límite de respuesta del motor, y el navegador puede reconectarse.

### Handlers tipados

```go
type CreateUser struct {
    Name string `json:"name"`
}

func (in CreateUser) Validate() error {
    if strings.TrimSpace(in.Name) == "" {
        return errors.New("name is required")
    }
    return nil
}

type UserResponse struct {
    Name string `json:"name"`
}

// api es un *goxis.Group. El compilador infiere los tipos.
err := goxis.Post(api, "/users", func(ctx *goxis.Context, in CreateUser) (UserResponse, error) {
    return UserResponse{Name: in.Name}, nil
})
```

`Post` responde 201 y `Get` responde 200 por defecto. Devuelve
`goxis.NoContent{}` para responder 204. Para otros métodos, estados de éxito
o políticas como `Protected`, `Roles` y `RateLimit`, usa
`goxis.RegisterTyped(api, goxis.Route{...}, status, handler)` y deja
`Route.Handler` vacío. Usa `goxis.NoInput` como entrada para rutas sin cuerpo.

El cuerpo requiere `application/json` o `application/*+json`. Goxis rechaza
un cuerpo vacío, JSON inválido, `null`, campos desconocidos en structs y
documentos adicionales. Si la entrada implementa `Validate() error`, se
ejecuta antes del handler. Las reglas de negocio se definen en ese método.
Los errores de entrada usan el envelope JSON de Goxis con 400 o 415.
Los errores del handler siguen la traducción habitual. Usa `ctx.Param`,
`ctx.Query` y `ctx.Request.Context()` para parámetros y cancelación.

### OpenAPI automático

Cada aplicación publica **OpenAPI 3.2.1** en `GET /openapi.json`.
Las rutas tipadas documentan su cuerpo JSON, respuesta de éxito, parámetros
del patrón y errores conocidos del framework. Las rutas sin tipos aparecen
con una respuesta genérica. El documento se genera a partir del registro
actual. Usa `app.OpenAPI()` para obtenerlo en Go o `goxis.WithoutOpenAPI()`
para desactivar el endpoint público y liberar su ruta.

Si un handler lee parámetros con `ctx.Query`, documéntalos pasando
`goxis.QueryParameter{Name: "limit", Kind: "integer"}` como argumento
opcional a `Get`, `Post` o `RegisterTyped`. Esta declaración no cambia
la lectura ni la validación del parámetro.

Los esquemas reflejan los tipos y etiquetas JSON. Las reglas de
`Validate()`, los formatos de serializadores personalizados y los campos
promovidos por structs embebidos no se infieren. Aplica la política de
exposición de tu servicio al documento, que incluye rutas protegidas.

### Consola de documentación

Abre `/docs` para explorar el contrato OpenAPI por ruta y método. Selecciona
una operación para editar parámetros, enviar JSON, ver un ejemplo cURL y
consultar el resultado. La consola genera ejemplos ilustrativos a partir de
los esquemas. Ajusta los valores a las reglas de tu API antes de enviar.
Las solicitudes se ejecutan contra la aplicación actual y pueden modificar
datos. Para rutas protegidas, introduce el token Bearer en el formulario.
El ejemplo cURL muestra un marcador en lugar del token ingresado.

El panel administrativo opcional muestra un ejemplo cURL dentro del detalle
de cada ruta en Rutas registradas. Los ejemplos salen del registro nativo y
funcionan con OpenAPI desactivado. La consola pública sigue disponible por separado. `goxis.WithoutOpenAPI()` desactiva ambos endpoints
públicos de documentación, `/openapi.json` y `/docs`.

En el panel, selecciona una ruta y abre su formulario **Probar ruta**. Puedes
editar los parámetros de ruta y consulta, pegar un token Bearer si hace falta
y ajustar el cuerpo JSON. El resultado muestra el estado HTTP, el tiempo hasta
recibir cabeceras y una vista previa de hasta 64 KiB. El navegador cancela la
espera después de 10 segundos. El formulario utiliza las rutas registradas
de Goxis y está disponible con OpenAPI desactivado.

Durante el apagado ordenado, el flujo SSE del panel observa la señal de
drenaje del transporte y deja de publicar eventos. Las solicitudes
ordinarias conservan su contexto hasta completar o alcanzar su plazo.
