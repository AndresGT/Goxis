package log_test

import (
	"errors"
	"fmt"
	"os"

	"github.com/AndresGT/Goxis/log"
)

func ExampleWrapError() {
	cause := log.NewError("DB_URL no está configurada")
	err := log.WrapError("iniciar servicio", cause)
	fmt.Println(err)
	fmt.Println(errors.Is(err, cause))
	fmt.Println(log.WrapError("sin error", nil) == nil)
	// Output:
	// iniciar servicio: DB_URL no está configurada
	// true
	// true
}

func ExampleWithTimeFormat() {
	logger := log.New(log.WithWriter(os.Stdout), log.WithFormat(log.FormatJSON), log.WithTimeFormat(""))
	logger.Info("servicio iniciado")
	// Output:
	// {"level":"INFO","message":"servicio iniciado"}
}
