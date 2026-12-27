# Integraciones SQL y Redis de refresh

Este módulo independiente importa los drivers PostgreSQL/MySQL y un cliente Redis solo para pruebas.
El módulo principal de Goxis no incorpora esas dependencias. `go test ./...` desde
la raíz no recorre módulos anidados: ejecuta este módulo explícitamente.

Usa bases **dedicadas y desechables**: la suite elimina y recrea
`goxis_refresh_tokens` y `goxis_access_revocations`. No ejecutes dos copias de la suite contra la misma base.
No configura ni modifica bases de producción.

```sh
cd security/token/integration
export GOXIS_TEST_POSTGRES_DSN='postgres://usuario:clave@127.0.0.1:5432/goxis_test?sslmode=disable'
export GOXIS_TEST_MYSQL_DSN='usuario:clave@tcp(127.0.0.1:3306)/goxis_test'
export GOXIS_TEST_REDIS_ADDR='127.0.0.1:6379'
go test -race -v ./...
go vet ./...
go build ./...
```

Sin una variable SQL se omite ese backend; una omisión no equivale a validación.
Las pruebas de Redis siempre usan un servidor en memoria (miniredis) y, con
`GOXIS_TEST_REDIS_ADDR`, también uno real. Usan claves propias y las eliminan.
La CI ejecuta la suite contra PostgreSQL, MySQL y Redis reales.
PostgreSQL debe permitir consultar `pg_stat_activity` para sus conexiones.
MySQL requiere permisos para consultar `information_schema.innodb_trx`
(normalmente PROCESS), crear tablas InnoDB y triggers de prueba. La coordinación
usa una transacción bloqueante y comprueba que ambas rotaciones están esperando
un bloqueo en el servidor antes de liberarlo. Usa pools/conexiones independientes.

Se comprueban READ COMMITTED, REPEATABLE READ y SERIALIZABLE. PostgreSQL bajo
los dos últimos niveles puede rechazar la transacción perdedora con 40001; la
suite comprueba el error y realiza un reintento explícito completo para detectar
la reutilización. En todos los casos la revocación confirmada se consulta desde
otra conexión después del retorno, incluido el rollback diferido de Rotate.
También se verifica que un fallo al insertar el reemplazo deshace el consumo.
Triggers temporales inyectan fallos de actualización familiar en ambos backends
y un fallo diferido de commit en PostgreSQL: se exige rechazo/error, se comprueba
el rollback desde otra conexión y se verifica que un reintento exitoso persiste
la revocación. El fallo de commit MySQL se cubre con el probe unitario, sin
atribuirle una inyección equivalente en el servidor real.
Las pruebas unitarias `sql_test.go` del paquete principal inyectan fallos en
inicio, lectura, actualización y commit, y exigen que nunca se anuncie
RotationReuseDetected sin commit confirmado.
