package engine

import (
	"slices"
	"sync"
)

// ActiveEndpoint describes a protocol endpoint currently running in this process.
type ActiveEndpoint struct {
	Protocol   string `json:"protocol"`
	Transport  string `json:"transport"`
	Address    string `json:"address"`
	Laboratory bool   `json:"laboratory"`
}

var activeEndpoints = struct {
	sync.Mutex
	counts map[ActiveEndpoint]int
}{counts: make(map[ActiveEndpoint]int)}

func registerEndpoint(endpoint ActiveEndpoint) func() {
	activeEndpoints.Lock()
	activeEndpoints.counts[endpoint]++
	activeEndpoints.Unlock()
	return func() {
		activeEndpoints.Lock()
		defer activeEndpoints.Unlock()
		activeEndpoints.counts[endpoint]--
		if activeEndpoints.counts[endpoint] == 0 {
			delete(activeEndpoints.counts, endpoint)
		}
	}
}

// ActiveEndpoints returns a snapshot of active native endpoints in this process.
func ActiveEndpoints() []ActiveEndpoint {
	activeEndpoints.Lock()
	defer activeEndpoints.Unlock()
	result := make([]ActiveEndpoint, 0, len(activeEndpoints.counts))
	for endpoint := range activeEndpoints.counts {
		result = append(result, endpoint)
	}
	slices.SortFunc(result, func(a, b ActiveEndpoint) int {
		for _, pair := range [][2]string{{a.Protocol, b.Protocol}, {a.Transport, b.Transport}, {a.Address, b.Address}} {
			if pair[0] < pair[1] {
				return -1
			}
			if pair[0] > pair[1] {
				return 1
			}
		}
		if a.Laboratory == b.Laboratory {
			return 0
		}
		if a.Laboratory {
			return 1
		}
		return -1
	})
	return result
}
