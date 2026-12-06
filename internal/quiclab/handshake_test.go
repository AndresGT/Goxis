package quiclab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func testHandshakes(t *testing.T) (*Handshake, *Handshake) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"lab.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	server := NewServerHandshake(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	client := newHandshake(tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, ServerName: "lab.test", RootCAs: roots,
	}}))
	return client, server
}

func TestProtectedTLSHandshake(t *testing.T) {
	client, server := testHandshakes(t)
	var err error
	defer server.Close()
	defer client.Close()
	clientCID := []byte("client-1")
	serverCID := []byte("server-1")
	clientParams := append([]byte{0x0f, 8}, clientCID...)
	serverParams := append(append([]byte{0, 8}, serverCID...), append([]byte{0x0f, 8}, serverCID...)...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = server.Start(ctx, serverParams); err != nil {
		t.Fatal(err)
	}
	out, err := client.Start(ctx, clientParams)
	if err != nil {
		t.Fatal(err)
	}
	clientInitial, err := InitialKeys(serverCID, false)
	if err != nil {
		t.Fatal(err)
	}
	serverInitial, err := InitialKeys(serverCID, true)
	if err != nil {
		t.Fatal(err)
	}
	var clientPN, serverPN [4]uint64
	var clientOffsets, serverOffsets [4]uint64
	transfer := func(out []CryptoData, src, dst *Handshake, sendCID, recvCID []byte, initial *Keys, pns, offsets *[4]uint64) []CryptoData {
		var replies []CryptoData
		for _, msg := range out {
			level := msg.Level
			send, receive, kind := initial, initial, uint8(0)
			if level == tls.QUICEncryptionLevelHandshake {
				send, receive, kind = src.WriteKeys[level], dst.ReadKeys[level], 2
				if send == nil || receive == nil {
					t.Fatal("missing handshake keys")
				}
			} else if level != tls.QUICEncryptionLevelInitial {
				t.Fatalf("unexpected level %v", level)
			}
			frame, err := AppendCryptoFrame(nil, offsets[level], msg.Data)
			if err != nil {
				t.Fatal(err)
			}
			if kind == 0 && len(frame) < 1200 {
				frame = append(frame, make([]byte, 1200-len(frame))...)
			}
			wire, err := SealLong(send, kind, recvCID, sendCID, nil, frame, pns[level])
			if err != nil {
				t.Fatal(err)
			}
			packet, err := ParsePacket(wire, 0)
			if err != nil || packet.Type != kind {
				t.Fatalf("packet kind=%d err=%v", packet.Type, err)
			}
			_, pn, payload, err := receive.Open(packet.Wire, packet.PNOffset, pns[level])
			if err != nil || pn != pns[level] {
				t.Fatalf("packet number=%d err=%v", pn, err)
			}
			offset, data, _, err := ParseCryptoFrame(payload)
			if err != nil || offset != offsets[level] || !bytes.Equal(data, msg.Data) {
				t.Fatalf("CRYPTO offset=%d err=%v", offset, err)
			}
			pns[level]++
			offsets[level] += uint64(len(data))
			next, err := dst.Handle(CryptoData{Level: level, Data: data})
			if err != nil {
				t.Fatal(err)
			}
			replies = append(replies, next...)
		}
		return replies
	}
	for i := 0; i < 8 && len(out) > 0; i++ {
		out = transfer(out, client, server, clientCID, serverCID, clientInitial, &clientPN, &clientOffsets)
		out = transfer(out, server, client, serverCID, clientCID, serverInitial, &serverPN, &serverOffsets)
	}
	level := tls.QUICEncryptionLevelApplication
	if !client.Done || !server.Done || server.conn.ConnectionState().NegotiatedProtocol != "h3" ||
		!bytes.Equal(client.PeerParameters, serverParams) || !bytes.Equal(server.PeerParameters, clientParams) ||
		client.WriteKeys[level] == nil || server.ReadKeys[level] == nil {
		t.Fatal("incomplete handshake, parameters, or application keys")
	}
	wire, err := client.WriteKeys[level].Seal([]byte{0x42, 0, 0, 0}, []byte{1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, body, err := server.ReadKeys[level].Open(wire, 1, 0); err != nil || !bytes.Equal(body, []byte{1}) {
		t.Fatalf("application packet: %x %v", body, err)
	}
}
