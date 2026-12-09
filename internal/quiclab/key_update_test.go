package quiclab

import (
	"bytes"
	"crypto/tls"
	"errors"
	"testing"
	"time"
)

func TestApplicationKeyPhaseUpdate(t *testing.T) {
	keys := func(value byte) *Keys {
		k, err := TrafficKeys(tls.TLS_AES_128_GCM_SHA256, bytes.Repeat([]byte{value}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	var client, server applicationKeys
	if err := client.init(keys(1), keys(2)); err != nil {
		t.Fatal(err)
	}
	if err := server.init(keys(2), keys(1)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0)
	const retention = time.Second
	seal := func(k *applicationKeys, pn uint64) []byte {
		write, phase, err := k.sending(pn, now)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := write.Seal([]byte{0x43 | phase, 0, 0, 0, 0}, []byte{1}, pn)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	old := seal(&client, 1)
	pn := uint64(maxLivePackets - 1<<16)
	client.acknowledge(0, now.Add(-retention), retention)
	next := seal(&client, pn)
	if client.writePhase != keyPhaseBit {
		t.Fatal("client did not update before the AEAD limit")
	}
	tampered := bytes.Clone(next)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := server.open(tampered, 1, pn, 7, now, retention, true); err == nil || server.writePhase != 0 {
		t.Fatal("unauthenticated packet changed phase")
	}
	if _, _, err := server.open(next, 1, pn, 7, now, retention, true); err != nil || server.writePhase != keyPhaseBit {
		t.Fatalf("server did not update in response: %v", err)
	}
	reply := seal(&server, 7)
	if _, _, err := client.open(reply, 1, 7, pn+1, now, retention, true); err != nil {
		t.Fatalf("new-phase response: %v", err)
	}
	if _, _, err := server.open(old, 1, pn+1, 8, now, retention, true); err != nil {
		t.Fatalf("reordered packet: %v", err)
	}
	if _, _, err := server.open(old, 1, pn+1, 8, now.Add(retention), retention, true); err == nil {
		t.Fatal("old keys accepted after retirement")
	}
	if _, _, err := client.sending(pn+maxLivePackets, now); !errors.Is(err, errKeyLimit) {
		t.Fatalf("unconfirmed update exceeded the AEAD limit: %v", err)
	}
}
