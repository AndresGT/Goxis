package quiclab

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t testing.TB, input string) []byte {
	t.Helper()
	value, err := hex.DecodeString(strings.Join(strings.Fields(input), ""))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestRFC9001ServerInitial(t *testing.T) {
	keys, err := InitialKeys(unhex(t, "8394c8f03e515708"), true)
	if err != nil {
		t.Fatal(err)
	}
	header := unhex(t, "c1000000010008f067a5502a4262b50040750001")
	payload := unhex(t, `
02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
020304`)
	wire := unhex(t, `
cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
2158407dd074ee`)
	checkVector(t, keys, header, payload, wire, 1)
	p, err := ParsePacket(append(bytes.Clone(wire), wire...), 0)
	if err != nil || p.Type != 0 || len(p.Wire) != len(wire) || len(p.SCID) != 8 {
		t.Fatalf("coalesced Initial: %+v %v", p, err)
	}
}

func TestRFC9001ChaChaShortHeader(t *testing.T) {
	keys, err := TrafficKeys(tls.TLS_CHACHA20_POLY1305_SHA256, unhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"))
	if err != nil {
		t.Fatal(err)
	}
	checkVector(t, keys, unhex(t, "4200bff4"), []byte{1}, unhex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"), 654360564)
}

func checkVector(t *testing.T, keys *Keys, header, payload, wire []byte, pn uint64) {
	t.Helper()
	got, err := keys.Seal(header, payload, pn)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("seal: %x %v", got, err)
	}
	packet, err := ParsePacket(wire, 0)
	if err != nil {
		t.Fatal(err)
	}
	h, n, body, err := keys.Open(packet.Wire, packet.PNOffset, pn)
	if err != nil || n != pn || !bytes.Equal(h, header) || !bytes.Equal(body, payload) {
		t.Fatalf("open: %x %d %x %v", h, n, body, err)
	}
	got[len(got)-1] ^= 1
	if _, _, _, err = keys.Open(got, packet.PNOffset, pn); err == nil {
		t.Fatal("accepted modified packet")
	}
	for i := 0; i < len(wire); i++ {
		if _, err := ParsePacket(wire[:i], 0); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
}

func TestRFC9000PacketNumber(t *testing.T) {
	if got := reconstructPacketNumber(0x9b32, 2, 0xa82f30eb); got != 0xa82f9b32 {
		t.Fatalf("packet number: %x", got)
	}
}

func FuzzParsePacket(f *testing.F) {
	f.Add(unhex(f, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"), uint8(0))
	f.Add(unhex(f, "c000000001088394c8f03e51570800004020"), uint8(8))
	f.Fuzz(func(t *testing.T, wire []byte, cidLen uint8) {
		packet, err := ParsePacket(wire, int(cidLen))
		if err != nil {
			return
		}
		if packet.PNOffset < 1 || len(packet.Wire) > len(wire) || len(packet.Wire)-packet.PNOffset < 20 {
			t.Fatalf("invalid protected packet bounds: offset=%d size=%d", packet.PNOffset, len(packet.Wire))
		}
	})
}
