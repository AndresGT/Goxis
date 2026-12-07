package quiclab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"time"
)

// RunLoopbackDemo runs two laboratory endpoints in this process, so a local
// dashboard can display their metrics. The certificate is scoped to this run.
func RunLoopbackDemo(ctx context.Context) error {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	serverSocket, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	defer serverSocket.Close()
	clientSocket, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	defer clientSocket.Close()
	server := NewServerHandshake(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	client := newHandshake(tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"},
	}}))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunUDPHandshake(ctx, serverSocket, netip.AddrPort{}, server) }()
	clientErr := RunUDPHandshake(ctx, clientSocket, serverSocket.LocalAddr().(*net.UDPAddr).AddrPort(), client)
	if clientErr != nil {
		cancel()
	}
	return errors.Join(clientErr, <-done)
}
