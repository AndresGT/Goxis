//go:build !linux

package quiclab

import "net"

func supportsGSO(*net.UDPConn) bool { return false }

func appendSegmentSize(oob []byte, _ int) []byte { return oob }
