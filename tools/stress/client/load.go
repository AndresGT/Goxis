package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	plainAddr  = "127.0.0.1:19080"
	secureAddr = "127.0.0.1:19443"
	statsURL   = "http://127.0.0.1:19999"
)

var (
	protocols = []string{"h1", "h1tls", "h2", "h3"}
	major     = map[string]int{"h1": 1, "h1tls": 1, "h2": 2, "h3": 3}
	insecure  = &tls.Config{InsecureSkipVerify: true} // Self-signed loopback server.
	sequence  atomic.Uint64
	tokens    [8]string
)

// clients holds independent connections to one protocol.
type clients struct {
	protocol, base string
	list           []*http.Client
}

func newClients(protocol, secure string, connections, perConnection int) *clients {
	c := &clients{protocol: protocol, base: "https://" + secure}
	if protocol == "h1" {
		c.base = "http://" + plainAddr
	}
	for range connections {
		var transport http.RoundTripper
		switch protocol {
		case "h2":
			transport = &http.Transport{TLSClientConfig: insecure.Clone(), ForceAttemptHTTP2: true, DisableCompression: true}
		case "h3":
			transport = &http3.Transport{TLSClientConfig: insecure.Clone(), DisableCompression: true}
		default:
			transport = &http.Transport{TLSClientConfig: insecure.Clone(), DisableCompression: true,
				MaxIdleConnsPerHost: perConnection, MaxConnsPerHost: perConnection}
		}
		c.list = append(c.list, &http.Client{Transport: transport, Timeout: 30 * time.Second})
	}
	return c
}

func (c *clients) close() {
	for _, client := range c.list {
		client.CloseIdleConnections()
		if closer, ok := client.Transport.(io.Closer); ok {
			_ = closer.Close()
		}
	}
}

func pattern(seed uint64, size int) []byte {
	b := make([]byte, size)
	for i := range b {
		seed = seed*6364136223846793005 + 1442695040888963407
		b[i] = byte(seed >> 56)
	}
	return b
}

// request returns "ok", an HTTP status or the reason of the failure. The
// content is always compared with the one this request must receive.
func (c *clients) request(ctx context.Context, client *http.Client, kind string) string {
	id := sequence.Add(1)
	method, url := http.MethodGet, fmt.Sprintf("%s/%s?id=%d", c.base, kind, id)
	var body io.Reader
	var want []byte
	switch kind {
	case "echo", "bigecho":
		want = pattern(id, map[string]int{"echo": 16 << 10, "bigecho": 900 << 10}[kind])
		method, url, body = http.MethodPost, c.base+"/echo", bytes.NewReader(want)
	case "blob", "bigblob":
		want = pattern(id, map[string]int{"blob": 256 << 10, "bigblob": 4 << 20}[kind])
		url = fmt.Sprintf("%s/blob?id=%d&size=%d", c.base, id, len(want))
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err.Error()
	}
	user := ""
	if kind == "private" {
		n := id % uint64(len(tokens))
		user = fmt.Sprint("user", n)
		req.Header.Set("Authorization", "Bearer "+tokens[n])
	}
	res, err := client.Do(req)
	if err != nil {
		return reason(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	switch {
	case err != nil:
		return "truncated: " + reason(err)
	case res.ProtoMajor != major[c.protocol]:
		return "wrong protocol " + res.Proto
	case res.StatusCode != http.StatusOK:
		return fmt.Sprint(res.StatusCode)
	case want != nil:
		if !bytes.Equal(got, want) {
			return "corrupt body"
		}
		return "ok"
	}
	var reply struct{ ID, Who string }
	if json.Unmarshal(got, &reply) != nil || reply.ID != fmt.Sprint(id) || reply.Who != user {
		return "corrupt body"
	}
	return "ok"
}

func reason(err error) string {
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	}
	text := err.Error()
	for _, known := range []string{"connection reset", "refused", "broken pipe", "EOF", "server closed idle"} {
		if strings.Contains(text, known) {
			return known
		}
	}
	if i := strings.LastIndex(text, "\": "); i >= 0 {
		text = text[i+3:]
	}
	return text[:min(len(text), 100)]
}

type result struct {
	name     string
	elapsed  time.Duration
	outcomes map[string]int
	latency  []time.Duration
}

// load keeps workers busy until d passes, rotating through kinds.
func load(name string, c *clients, workers int, d time.Duration, kinds ...string) *result {
	defer c.close()
	r := &result{name: name, elapsed: d, outcomes: map[string]int{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for w := range workers {
		wg.Go(func() {
			outcomes := map[string]int{}
			var latency []time.Duration
			for i := w; time.Now().Before(end); i++ {
				start := time.Now()
				outcome := c.request(context.Background(), c.list[w%len(c.list)], kinds[i%len(kinds)])
				outcomes[outcome]++
				if outcome == "ok" {
					latency = append(latency, time.Since(start))
				}
			}
			mu.Lock()
			defer mu.Unlock()
			r.latency = append(r.latency, latency...)
			for outcome, n := range outcomes {
				r.outcomes[outcome] += n
			}
		})
	}
	wg.Wait()
	slices.Sort(r.latency)
	return r
}

func (r *result) quantile(q float64) time.Duration {
	if len(r.latency) == 0 {
		return 0
	}
	return r.latency[min(len(r.latency)-1, int(q*float64(len(r.latency))))].Round(10 * time.Microsecond)
}

func (r *result) print() {
	fmt.Printf("  %-16s %8.0f ok/s  p50 %-9v p99 %-9v max %-9v %v\n", r.name,
		float64(len(r.latency))/r.elapsed.Seconds(), r.quantile(.5), r.quantile(.99), r.quantile(1), r.outcomes)
}

// only fails the run when an outcome is not in allowed or nothing succeeded.
func (r *result) only(allowed ...string) {
	for outcome, n := range r.outcomes {
		if !slices.Contains(allowed, outcome) {
			fail("%s: %d × %s", r.name, n, outcome)
		}
	}
	if r.outcomes["ok"] == 0 {
		fail("%s: no request succeeded", r.name)
	}
}

// everyProtocol runs the same load on all protocols at once.
func everyProtocol(connections, workers int, d time.Duration, kinds ...string) []*result {
	results := make([]*result, len(protocols))
	var wg sync.WaitGroup
	for i, p := range protocols {
		wg.Go(func() {
			results[i] = load(p, newClients(p, secureAddr, connections, (workers+connections-1)/connections), workers, d, kinds...)
		})
	}
	wg.Wait()
	for _, r := range results {
		r.print()
	}
	return results
}
