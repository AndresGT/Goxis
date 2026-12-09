package quiclab

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"errors"
	"time"
)

const (
	keyPhaseBit              = 0x04
	maxFailedAuthentications = 1 << 36
)

var errKeyLimit = errors.New("quiclab: QUIC packet protection key limit reached")

func (k *Keys) next() (*Keys, error) {
	hash := sha256.New
	if k.suite == tls.TLS_AES_256_GCM_SHA384 {
		hash = sha512.New384
	}
	secret, err := expand(hash, k.secret, "quic ku", hash().Size())
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	next, err := TrafficKeys(k.suite, secret)
	if err == nil {
		next.mask = k.mask
	}
	return next, err
}

type applicationKeys struct {
	failedAuthentications           uint64
	read, nextRead, previous, write *Keys
	readPhase, writePhase           byte
	firstRead, firstWrite           uint64
	retireAt, updateAfter           time.Time
	confirmed                       bool
}

func (k *applicationKeys) init(read, write *Keys) error {
	if read == nil || write == nil {
		return errPacket
	}
	next, err := read.next()
	if err != nil {
		return err
	}
	k.read, k.nextRead, k.write = read, next, write
	return nil
}

func (k *applicationKeys) advanceWrite(pn uint64) error {
	next, err := k.write.next()
	if err != nil {
		return err
	}
	clear(k.write.secret)
	k.write = next
	k.writePhase ^= keyPhaseBit
	k.firstWrite, k.confirmed = pn, false
	return nil
}

func (k *applicationKeys) acknowledge(largest uint64, now time.Time, retention time.Duration) {
	if !k.confirmed && largest >= k.firstWrite {
		k.confirmed = true
		k.updateAfter = now.Add(retention)
	}
}

func (k *applicationKeys) sending(pn uint64, now time.Time) (*Keys, byte, error) {
	used := pn - k.firstWrite
	if used >= maxLivePackets-(1<<16) && k.confirmed && !now.Before(k.updateAfter) {
		if err := k.advanceWrite(pn); err != nil {
			return nil, 0, err
		}
	}
	if pn-k.firstWrite >= maxLivePackets {
		return nil, 0, errKeyLimit
	}
	return k.write, k.writePhase, nil
}

func (k *applicationKeys) expire(now time.Time) {
	if k.previous != nil && !now.Before(k.retireAt) {
		k.previous = nil
	}
}

func (k *applicationKeys) open(wire []byte, offset int, expected, nextSend uint64, now time.Time, retention time.Duration, commit bool) (uint64, []byte, error) {
	k.expire(now)
	header, pn, err := k.read.unprotect(wire, offset, expected)
	if err != nil {
		return 0, nil, err
	}
	phase := header[0] & keyPhaseBit
	keys := k.read
	if phase != k.readPhase {
		switch {
		case pn < k.firstRead:
			keys = k.previous
		case pn >= expected:
			keys = k.nextRead
		default:
			return 0, nil, errPacket
		}
	}
	if keys == nil {
		return 0, nil, errPacket
	}
	payload, err := keys.openPayload(wire, header, pn)
	if err != nil {
		if err != errPacket {
			k.failedAuthentications++
			if k.failedAuthentications >= maxFailedAuthentications {
				return 0, nil, errKeyLimit
			}
		}
		return 0, nil, err
	}
	if keys == k.nextRead && commit {
		next, err := keys.next()
		if err != nil {
			return 0, nil, err
		}
		if k.writePhase != phase {
			if err := k.advanceWrite(nextSend); err != nil {
				return 0, nil, err
			}
		}
		clear(k.read.secret)
		k.previous, k.read, k.nextRead = k.read, keys, next
		k.firstRead, k.readPhase, k.retireAt = pn, phase, now.Add(retention)
	} else if keys == k.read && commit && pn < k.firstRead {
		k.firstRead = pn
	}
	return pn, payload, nil
}
