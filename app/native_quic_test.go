package goxis

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/engine"
)

func TestRunTLSNativeQUICDashboardSSE(t *testing.T) {
	version, err := exec.Command("curl", "-V").Output()
	if err != nil || !strings.Contains(string(version), " HTTP3 ") {
		t.Skip("curl with HTTP/3 required")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := socket.LocalAddr().(*net.UDPAddr).Port
	_ = socket.Close()
	app := New(WithAdminPanel(testAdminPanelConfig(t)), WithHTTP3Advertisement(port))
	defer app.Close()
	cookie := adminPanelCookie(t, app)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.RunTLS(ctx, "127.0.0.1:0", config) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(12 * time.Second):
			t.Error("RunTLS did not stop")
		}
	}()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	startup, stopStartup := context.WithTimeout(ctx, 2*time.Second)
	defer stopStartup()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
waitForListener:
	for {
		for _, endpoint := range engine.ActiveEndpoints() {
			if endpoint.Protocol == "HTTP/3" && endpoint.Address == address && !endpoint.Laboratory {
				break waitForListener
			}
		}
		select {
		case <-startup.Done():
			t.Fatal("HTTP/3 listener did not start")
		case <-ticker.C:
		}
	}
	url := "https://" + address + defaultAdminPanelPath + "/api/events"
	out, err := exec.Command("curl", "--http3-only", "--noproxy", "*", "-ksSN",
		"--max-time", "11", "--cookie", cookie.Name+"="+cookie.Value,
		"--write-out", "\n%{http_version} %{http_code}", url).CombinedOutput()
	// curl times out deliberately while the authenticated SSE connection is open.
	exit, ok := err.(*exec.ExitError)
	output := string(out)
	if !ok || exit.ExitCode() != 28 || !strings.Contains(output, "3 200") ||
		!strings.Contains(output, "event: metrics") || strings.Count(output, "event: performance") < 3 {
		t.Fatalf("expected HTTP/3 SSE across two periodic updates: %v, %q", err, out)
	}
}
