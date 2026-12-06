# Benchmarks de Goxis Log — fase 2

Medición realizada el 5 de noviembre de 2026, Linux amd64, AMD Ryzen 5 7520U,
con cinco muestras por caso, GOMAXPROCS=4 y destino io.Discard. Misma suite antes
y después de las correcciones. Se muestran medianas; no se afirma significancia
estadística. Estas cifras no representan latencia de disco, red ni del panel.

```sh
go test ./log -run '^$' -bench BenchmarkLogger -benchmem -benchtime=200ms -count=5 -cpu=4
```

| Caso | Antes ns/op | Después ns/op | Variación | B/op antes → después | allocs/op antes → después |
| --- | ---: | ---: | ---: | ---: | ---: |
| text/message | 2850 | 2829 | -0.7% | 144 → 144 | 5 → 5 |
| text/fields | 3915 | 3942 | +0.7% | 368 → 368 | 12 → 12 |
| text/parallel | 741.2 | 720.6 | -2.8% | 144 → 144 | 5 → 5 |
| text/access | 4010 | 4105 | +2.4% | 713 → 745 | 21 → 22 |
| text/access_filtered | 4022 | 2.76 | -99.9% | 713 → 0 | 21 → 0 |
| json/message | 3374 | 3565 | +5.7% | 336 → 400 | 5 → 6 |
| json/fields | 5417 | 5646 | +4.2% | 592 → 656 | 15 → 16 |
| json/parallel | 887.1 | 975.2 | +9.9% | 336 → 400 | 5 → 6 |
| json/access | 7690 | 7409 | -3.7% | 1240 → 1304 | 28 → 29 |
| json/access_filtered | 7604 | 2.814 | -100.0% | 1240 → 0 | 28 → 0 |

El caso access_filtered cambia de comportamiento: antes se formateaba y escribía
el registro pese al mínimo ERROR; ahora se rechaza antes de asignar campos.
Por ello su mejora refleja una corrección funcional, no una comparación de dos
implementaciones que hacen el mismo trabajo.

JSON añade una asignación por registro debido a la representación privada con
timestamp opcional. La salida incorpora recuperación de pánicos de serializadores
y fallback seguro; no se rediseñó el mecanismo de sincronización. Los access logs
textuales añaden una asignación para construir el prefijo con fecha opcional.

Los tiempos varían con carga, frecuencia de CPU y entorno. Las diferencias pequeñas
de estas muestras no justifican una conclusión de mejora o regresión significativa.
Los benchmarks paralelos miden un logger compartido con el mutex existente; no
miden writers lentos, persistencia ni backpressure.
