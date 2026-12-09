package quiclab

import "sync"

// Metrics describes only the in-process UDP laboratory.
type Metrics struct {
	KeyUpdates    uint64  `json:"key_updates"`
	PathChanges   uint64  `json:"path_changes"`
	CIDRetired    uint64  `json:"cid_retired"`
	CIDRotated    uint64  `json:"cid_rotated"`
	Active        uint64  `json:"active"`
	Completed     uint64  `json:"completed"`
	Failed        uint64  `json:"failed"`
	Paced         uint64  `json:"paced"`
	Lost          uint64  `json:"lost"`
	Persistent    uint64  `json:"persistent"`
	CE            uint64  `json:"ce"`
	ECNDisabled   uint64  `json:"ecn_disabled"`
	WindowBytes   int     `json:"window_bytes"`
	InFlightBytes int     `json:"in_flight_bytes"`
	RTTMS         float64 `json:"rtt_ms"`
}

var telemetry struct {
	sync.Mutex
	data Metrics
}

func Snapshot() Metrics {
	telemetry.Lock()
	defer telemetry.Unlock()
	return telemetry.data
}

func updateMetrics(update func(*Metrics)) {
	telemetry.Lock()
	defer telemetry.Unlock()
	update(&telemetry.data)
}
