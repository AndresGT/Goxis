package goxis_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	goxis "github.com/AndresGT/Goxis/app"
)

func TestConfiguredLimitsOverTLS(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	config := goxis.DefaultHTTPServerConfig()
	config.IdleTimeout = 300 * time.Millisecond
	config.HandlerTimeout = 1500 * time.Millisecond
	config.MaxBodyBytes = 2 << 20
	config.MaxResponseBytes = 9 << 20
	config.MaxConcurrentRequests = 1
	app := goxis.New(goxis.WithHTTPServerConfig(config))
	entered := make(chan struct{}, 1)
	var running, peak atomic.Int32
	if err := app.Group("/").RegisterRoutes([]goxis.Route{
		{Method: "POST", Path: "/up", Handler: func(ctx *goxis.Context) error { return ctx.Text(200, "ok") }},
		{Method: "GET", Path: "/big", Handler: func(ctx *goxis.Context) error {
			_, err := ctx.Writer.Write(make([]byte, 9<<20))
			return err
		}},
		{Method: "GET", Path: "/quiet", Handler: func(ctx *goxis.Context) error {
			n := running.Add(1)
			for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			defer running.Add(-1)
			// Stay silent for longer than IdleTimeout after the first event.
			if _, err := ctx.Writer.Write([]byte("first ")); err != nil {
				return err
			}
			if err := ctx.Writer.Flush(); err != nil {
				return err
			}
			select {
			case entered <- struct{}{}:
			default:
			}
			time.Sleep(900 * time.Millisecond)
			_, err := ctx.Writer.Write([]byte("last"))
			return err
		}},
		{Method: "GET", Path: "/slow", Handler: func(ctx *goxis.Context) error {
			<-ctx.Request.Context().Done()
			return ctx.Request.Context().Err()
		}},
	}); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.RunTLS(ctx, addr, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal(err)
		}
	}
	for _, h2 := range []bool{false, true} {
		name := "HTTP/1.1"
		if h2 {
			name = "HTTP/2.0"
		}
		t.Run(name, func(t *testing.T) {
			newClient := func() *http.Client {
				transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
				t.Cleanup(transport.CloseIdleConnections)
				return &http.Client{Transport: transport, Timeout: 5 * time.Second}
			}
			call := func(method, path, body string) (int, string) {
				t.Helper()
				request, err := http.NewRequest(method, "https://"+addr+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				response, err := newClient().Do(request)
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				defer response.Body.Close()
				data, err := io.ReadAll(response.Body)
				if err != nil || response.Proto != name {
					t.Fatalf("%s: %s, %d bytes, %v", path, response.Proto, len(data), err)
				}
				return response.StatusCode, string(data)
			}
			if status, body := call("POST", "/up", strings.Repeat("a", 3<<19)); status != 200 || body != "ok" {
				t.Fatalf("1.5 MiB body: %d %q", status, body)
			}
			if status, body := call("GET", "/big", ""); status != 200 || len(body) != 9<<20 {
				t.Fatalf("9 MiB response: %d, %d bytes", status, len(body))
			}
			if status, body := call("GET", "/quiet", ""); status != 200 || body != "first last" {
				t.Fatalf("quiet stream: %d %q", status, body)
			}
			start := time.Now()
			if status, _ := call("GET", "/slow", ""); status < 500 || time.Since(start) < time.Second || time.Since(start) > 3*time.Second {
				t.Fatalf("handler timeout: %d after %s", status, time.Since(start))
			}
			if h2 {
				// Refused streams are retried by the client. Handlers on separate
				// connections must still share the server limit.
				peak.Store(0)
				results := make(chan error, 2)
				for range 2 {
					client := newClient()
					go func() {
						response, err := client.Get("https://" + addr + "/quiet")
						if err == nil {
							_, err = io.Copy(io.Discard, response.Body)
							_ = response.Body.Close()
						}
						results <- err
					}()
				}
				for range 2 {
					if err := <-results; err != nil {
						t.Error(err)
					}
				}
				if peak.Load() != 1 {
					t.Errorf("%d handlers ran at once", peak.Load())
				}
				return
			}
			<-entered // discard the earlier signal
			busy := make(chan error, 1)
			client := newClient()
			go func() {
				response, err := client.Get("https://" + addr + "/quiet")
				if err == nil {
					_, err = io.Copy(io.Discard, response.Body)
					_ = response.Body.Close()
				}
				busy <- err
			}()
			<-entered
			if status, _ := call("POST", "/up", "a"); status != 503 {
				t.Errorf("second concurrent request: %d", status)
			}
			if err := <-busy; err != nil {
				t.Error(err)
			}
		})
	}
}
