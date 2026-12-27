// Command server is the target of the stress tool. Do not expose it: it
// publishes runtime data and issues tokens without authentication.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	goxis "github.com/AndresGT/Goxis/app"
	"github.com/AndresGT/Goxis/middleware"
	"github.com/AndresGT/Goxis/security/token"
)

const (
	plainAddr  = "127.0.0.1:19080"
	secureAddr = "127.0.0.1:19443"
	statsAddr  = "127.0.0.1:19999"
	http3Port  = 19443
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress server:", err)
		os.Exit(1)
	}
}

// pattern derives the body from the request, so a mixed-up response shows.
func pattern(seed uint64, size int) []byte {
	b := make([]byte, size)
	for i := range b {
		seed = seed*6364136223846793005 + 1442695040888963407
		b[i] = byte(seed >> 56)
	}
	return b
}

func echoID(c *goxis.Context) error {
	return c.JSON(200, map[string]string{"id": c.Query("id"), "who": c.Identity()})
}

func slow(d time.Duration) goxis.Handler {
	return func(c *goxis.Context) error { time.Sleep(d); return echoID(c) }
}

func write(c *goxis.Context, body []byte) error {
	c.WriteHeader(200)
	for len(body) > 0 {
		n := min(len(body), 32<<10)
		if _, err := c.Writer.Write(body[:n]); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

func blob(c *goxis.Context) error {
	size, _ := strconv.Atoi(c.Query("size"))
	seed, _ := strconv.ParseUint(c.Query("id"), 10, 64)
	return write(c, pattern(seed, min(max(size, 0), 8<<20)))
}

func stats(w http.ResponseWriter, _ *http.Request) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	_ = json.NewEncoder(w).Encode(map[string]float64{"goroutines": float64(runtime.NumGoroutine()), "heap_mb": float64(m.HeapAlloc) / 1e6})
}

func certificate() *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	check(err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func main() {
	high := flag.Bool("high", false, "raise the connection and handler limits")
	flag.Parse()
	config := goxis.DefaultHTTPServerConfig()
	if *high {
		config.MaxConnections, config.MaxConcurrentRequests = 4096, 2048
	}
	secret := make([]byte, 32)
	_, err := rand.Read(secret)
	check(err)
	tokens, err := token.NewJWTManager(token.JWTConfig{SecretKey: secret, AccessTokenDuration: 48 * time.Hour})
	check(err)
	app := goxis.New(goxis.WithHTTPServerConfig(config), goxis.WithHTTP3Advertisement(http3Port), goxis.WithAuthorizer(middleware.NewRBAC(tokens)))
	check(app.Group("/").RegisterRoutes([]goxis.Route{
		{Method: goxis.GET, Path: "/json", Handler: echoID},
		{Method: goxis.GET, Path: "/private", Protected: true, Handler: echoID},
		{Method: goxis.GET, Path: "/limited", RateLimit: 1000, Handler: echoID},
		{Method: goxis.GET, Path: "/slow", Handler: slow(50 * time.Millisecond)},
		{Method: goxis.GET, Path: "/queued", MaxConcurrent: 8, QueueLimit: 16, Handler: slow(20 * time.Millisecond)},
		{Method: goxis.GET, Path: "/blob", Handler: blob},
		{Method: goxis.POST, Path: "/echo", Handler: func(c *goxis.Context) error { return write(c, c.Request.Body) }},
		{Method: goxis.GET, Path: "/panic", Handler: func(*goxis.Context) error { panic("stress") }},
	}))
	http.HandleFunc("/stats", stats)
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		raw, err := tokens.GenerateAccessToken(token.Claims{UserID: r.URL.Query().Get("user")})
		check(err)
		fmt.Fprint(w, raw)
	})
	go func() { check(http.ListenAndServe(statsAddr, nil)) }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 2)
	go func() { done <- app.RunContext(ctx, plainAddr) }()
	go func() { done <- app.RunTLS(ctx, secureAddr, certificate()) }()
	check(<-done)
	check(<-done)
}
