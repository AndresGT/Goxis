//go:build linux

package quiclab

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

func enableECN(s *net.UDPConn) bool {
	raw, err := s.SyscallConn()
	if err != nil {
		return false
	}
	var enabled bool
	err = raw.Control(func(fd uintptr) {
		family, err := unix.Getsockname(int(fd))
		if err != nil {
			return
		}
		switch family.(type) {
		case *unix.SockaddrInet4:
			enabled = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1) == nil
		case *unix.SockaddrInet6:
			enabled = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1) == nil
		}
	})
	return err == nil && enabled
}

func ecnControl(ip netip.Addr, mark byte) []byte {
	level, kind, size := unix.IPPROTO_IP, unix.IP_TOS, 1
	if !ip.Unmap().Is4() {
		level, kind, size = unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 4
	}
	oob := make([]byte, unix.CmsgSpace(size))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	header.Level, header.Type = int32(level), int32(kind)
	header.SetLen(unix.CmsgLen(size))
	data := oob[unix.CmsgLen(0):]
	if size == 1 {
		data[0] = mark
	} else {
		*(*int32)(unsafe.Pointer(&data[0])) = int32(mark)
	}
	return oob
}

func readECN(oob []byte) byte {
	for len(oob) > 0 {
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			break
		}
		if h.Level == unix.IPPROTO_IP && h.Type == unix.IP_TOS && len(data) > 0 {
			return data[0] & 3
		}
		if h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_TCLASS && len(data) >= 4 {
			return byte(*(*int32)(unsafe.Pointer(&data[0]))) & 3
		}
		oob = rest
	}
	return 0
}
