//go:build !linux

package quiclab

import (
	"net"
	"net/netip"
)

func enableECN(*net.UDPConn) bool        { return false }
func ecnControl(netip.Addr, byte) []byte { return nil }
func readECN([]byte) byte                { return 0 }
