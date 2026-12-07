package quiclab

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
)

// CryptoData carries ordered TLS bytes at one encryption level. The lab caller
// is responsible for CRYPTO frame reassembly before passing data to Handle.
type CryptoData struct {
	Level tls.QUICEncryptionLevel
	Data  []byte
}

// Handshake adapts Go TLS to QUIC. Use it from one goroutine.
type Handshake struct {
	conn                *tls.QUICConn
	ReadKeys, WriteKeys map[tls.QUICEncryptionLevel]*Keys
	PeerParameters      []byte
	Done                bool
	peer                netip.AddrPort
}

func NewServerHandshake(config *tls.Config) *Handshake {
	config = labTLSConfig(config)
	if choose := config.GetConfigForClient; choose != nil {
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := choose(hello)
			if selected == nil || err != nil {
				return selected, err
			}
			return labTLSConfig(selected), nil
		}
	}
	return newHandshake(tls.QUICServer(&tls.QUICConfig{TLSConfig: config}))
}

func labTLSConfig(config *tls.Config) *tls.Config {
	config = config.Clone()
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{"h3"}
	config.SessionTicketsDisabled = true
	return config
}

func newHandshake(conn *tls.QUICConn) *Handshake {
	return &Handshake{
		conn:      conn,
		ReadKeys:  make(map[tls.QUICEncryptionLevel]*Keys),
		WriteKeys: make(map[tls.QUICEncryptionLevel]*Keys),
	}
}

func (h *Handshake) Start(ctx context.Context, parameters []byte) ([]CryptoData, error) {
	h.conn.SetTransportParameters(bytes.Clone(parameters))
	if err := h.conn.Start(ctx); err != nil {
		return nil, err
	}
	return h.events()
}

func (h *Handshake) Handle(data CryptoData) ([]CryptoData, error) {
	if err := h.conn.HandleData(data.Level, data.Data); err != nil {
		return nil, err
	}
	return h.events()
}

func (h *Handshake) Close() error { return h.conn.Close() }

func (h *Handshake) events() ([]CryptoData, error) {
	var output []CryptoData
	for {
		event := h.conn.NextEvent()
		switch event.Kind {
		case tls.QUICNoEvent:
			return output, nil
		case tls.QUICErrorEvent:
			return nil, event.Err
		case tls.QUICWriteData:
			output = append(output, CryptoData{Level: event.Level, Data: bytes.Clone(event.Data)})
		case tls.QUICTransportParameters:
			h.PeerParameters = bytes.Clone(event.Data)
		case tls.QUICHandshakeDone:
			h.Done = true
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			if event.Level == tls.QUICEncryptionLevelEarly {
				return nil, errors.New("quiclab: early data is disabled")
			}
			keys, err := TrafficKeys(event.Suite, event.Data)
			if err != nil {
				return nil, err
			}
			if event.Kind == tls.QUICSetReadSecret {
				h.ReadKeys[event.Level] = keys
			} else {
				h.WriteKeys[event.Level] = keys
			}
		}
	}
}

// TLSState returns the negotiated TLS parameters.
func (h *Handshake) TLSState() tls.ConnectionState { return h.conn.ConnectionState() }

// Peer returns the pinned UDP address once a peer is selected.
func (h *Handshake) Peer() netip.AddrPort { return h.peer }

// NewClientHandshake constructs an h3 client using the supplied trust settings.
func NewClientHandshake(config *tls.Config) *Handshake {
	return newHandshake(tls.QUICClient(&tls.QUICConfig{TLSConfig: labTLSConfig(config)}))
}
