// Command client stresses a Goxis server over HTTP/1.1, HTTP/2 and HTTP/3. It
// starts the server itself and exits with status 1 when a scenario fails.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var failures int
var failuresMu sync.Mutex

func fail(format string, args ...any) {
	failuresMu.Lock()
	defer failuresMu.Unlock()
	failures++
	fmt.Printf("  FAIL "+format+"\n", args...)
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress:", err)
		os.Exit(2)
	}
}

type server struct {
	cmd  *exec.Cmd
	done chan error
}

func startServer(binary, logs string, high bool) *server {
	// Another process on these ports would receive the load instead.
	if conn, err := net.DialTimeout("tcp", plainAddr, time.Second); err == nil {
		_ = conn.Close()
		fatal(fmt.Errorf("%s is already in use", plainAddr))
	}
	log, err := os.OpenFile(logs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	fatal(err)
	defer log.Close()
	s := &server{cmd: exec.Command(binary, fmt.Sprintf("-high=%v", high)), done: make(chan error, 1)}
	s.cmd.Stderr = log // Requests are logged to stdout, which is discarded.
	fatal(s.cmd.Start())
	go func() { s.done <- s.cmd.Wait() }()
	for range 100 {
		conn, err := net.Dial("tcp", secureAddr)
		if err == nil {
			_ = conn.Close()
			for i := range tokens {
				tokens[i] = string(get(fmt.Sprintf("/token?user=user%d", i)))
			}
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = s.cmd.Process.Kill()
	fatal(fmt.Errorf("the server did not start; see %s", logs))
	return nil
}

func (s *server) stop() {
	start := time.Now()
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-s.done:
		if err != nil {
			fail("server exit: %v", err)
		}
		fmt.Printf("  server stopped in %v\n", time.Since(start).Round(time.Millisecond))
	case <-time.After(20 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
		fail("the server did not stop in 20 s")
	}
}

func get(path string) []byte {
	res, err := http.Get(statsURL + path)
	fatal(err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	fatal(err)
	return body
}

func stats() (s struct {
	Goroutines float64
	Heap       float64 `json:"heap_mb"`
}) {
	fatal(json.Unmarshal(get("/stats"), &s))
	return s
}

// healthy verifies that every protocol still works without a single error.
func healthy() {
	for _, p := range protocols {
		load(p+" after", newClients(p, secureAddr, 2, 2), 4, 500*time.Millisecond, "json").only("ok")
	}
}

func throughput(d time.Duration) {
	for _, kind := range []string{"json", "private", "echo", "blob"} {
		for _, p := range protocols {
			r := load(p+" "+kind, newClients(p, secureAddr, 16, 4), 64, d, kind)
			r.print()
			r.only("ok")
		}
	}
}

func overload(d time.Duration) {
	for _, p := range protocols {
		r := load(p, newClients(p, secureAddr, 40, 5), 200, d, "slow")
		r.print()
		// HTTP/2 refuses the stream and Go's client retries with growing waits.
		allowed := []string{"ok", "503"}
		if p == "h2" {
			allowed = append(allowed, "timeout")
		}
		r.only(allowed...)
	}
	for _, r := range everyProtocol(4, 12, d, "queued") {
		r.only("ok", "503")
	}
	healthy()
}

func rateLimit(d time.Duration) {
	admitted := 0
	for _, r := range everyProtocol(4, 12, min(d, 10*time.Second), "limited") {
		r.only("ok", "429")
		admitted += r.outcomes["ok"]
	}
	if admitted != 1000 {
		fail("admitted %d requests, want 1000", admitted)
	}
}

func loss(d time.Duration) {
	for _, rate := range []float64{0, .01, .05} {
		relay, err := newLossyRelay(rate, 10*time.Millisecond)
		fatal(err)
		r := load(fmt.Sprintf("h3 loss %.0f%%", rate*100), newClients("h3", relay.front.LocalAddr().String(), 4, 4), 16, d, "json", "echo", "blob")
		r.print()
		r.only("ok")
		fmt.Printf("  %-16s dropped %d of %d datagrams\n", "", relay.dropped.Load(), relay.carried.Load())
		relay.close()
	}
}

var garbage = []string{
	"GET / HTTP/1.1\r\nHost: a",
	"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nabc",
	"GET /json HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
	"\x00\xff\x16\x03",
}

func sendGarbage(end time.Time) {
	for time.Now().Before(end) {
		if conn, err := net.Dial("tcp", []string{plainAddr, secureAddr}[rand.IntN(2)]); err == nil {
			_, _ = io.WriteString(conn, garbage[rand.IntN(len(garbage))])
			time.Sleep(time.Duration(rand.IntN(10)) * time.Millisecond)
			_ = conn.Close()
		}
		if conn, err := net.Dial("udp", secureAddr); err == nil {
			data := make([]byte, 1+rand.IntN(1400))
			for i := range data {
				data[i] = byte(rand.Uint32())
			}
			for range 20 {
				data[0] = byte(rand.Uint32())
				_, _ = conn.Write(data)
			}
			_ = conn.Close()
		}
	}
}

// abandon cancels requests at random moments, also while they transfer data.
func abandon(protocol string, end time.Time) {
	kinds := []string{"bigblob", "bigecho", "slow", "json", "panic", "queued"}
	for time.Now().Before(end) {
		c := newClients(protocol, secureAddr, 1, 4)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 5 {
					ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(20_000))*time.Microsecond)
					c.request(ctx, c.list[0], kinds[rand.IntN(len(kinds))])
					cancel()
				}
			})
		}
		wg.Wait()
		c.close()
	}
}

func chaos(d time.Duration) {
	before := stats()
	end := time.Now().Add(d)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { sendGarbage(end) })
		for _, p := range protocols {
			wg.Go(func() { abandon(p, end) })
		}
	}
	for _, r := range everyProtocol(2, 8, d, "json", "echo", "blob") {
		r.only("ok")
	}
	wg.Wait()
	healthy()
	// Connections that Go's client dials and never uses close by idle timeout
	// after two minutes, so allow some of them.
	time.Sleep(3 * time.Second)
	after := stats()
	fmt.Printf("  goroutines %.0f -> %.0f, heap %.1f -> %.1f MB\n", before.Goroutines, after.Goroutines, before.Heap, after.Heap)
}

func soak(d time.Duration) {
	stop := make(chan struct{})
	var heaps []float64
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(d / 20):
				s := stats()
				heaps = append(heaps, s.Heap)
				fmt.Printf("  heap %6.1f MB  goroutines %.0f\n", s.Heap, s.Goroutines)
			}
		}
	})
	results := everyProtocol(8, 32, d, "json", "private", "echo", "blob", "json", "slow")
	close(stop)
	wg.Wait()
	for _, r := range results {
		r.only("ok")
	}
	// The connections stay open, so a leak per request raises the last samples.
	quarter := len(heaps) / 4
	if quarter == 0 {
		return
	}
	average := func(values []float64) (sum float64) {
		for _, v := range values {
			sum += v / float64(len(values))
		}
		return
	}
	first, last := average(heaps[:quarter]), average(heaps[len(heaps)-quarter:])
	if last > 1.5*first+16 {
		fail("the heap grew from %.1f to %.1f MB under constant load", first, last)
	}
}

func shutdown(s *server) {
	var wg sync.WaitGroup
	wg.Go(func() {
		for _, r := range everyProtocol(8, 32, 3*time.Second, "slow", "json", "blob") {
			for outcome, n := range r.outcomes {
				if strings.HasPrefix(outcome, "truncated") || strings.HasPrefix(outcome, "corrupt") {
					fail("%s: %d × %s", r.name, n, outcome)
				}
			}
		}
	})
	time.Sleep(2 * time.Second)
	s.stop()
	wg.Wait()
}

func main() {
	d := flag.Duration("d", 5*time.Second, "duration of each load")
	soakTime := flag.Duration("soak", time.Minute, "duration of the soak scenario")
	run := flag.String("run", "throughput,overload,ratelimit,loss,chaos,soak,shutdown", "scenarios to run")
	race := flag.Bool("race", false, "build the server with the race detector")
	flag.Parse()

	dir, err := os.MkdirTemp("", "goxis-stress-")
	fatal(err)
	binary, logs := filepath.Join(dir, "server"), filepath.Join(dir, "server.log")
	args := []string{"build", "-o", binary}
	if *race {
		args = append(args, "-race")
	}
	build := exec.Command("go", append(args, ".")...)
	build.Dir, build.Stderr = filepath.Join("..", "server"), os.Stderr
	fatal(build.Run())

	scenarios := map[string]struct {
		high bool
		run  func()
	}{
		"throughput": {true, func() { throughput(*d) }},
		"overload":   {false, func() { overload(*d) }}, // Exceeds the default limits.
		"ratelimit":  {true, func() { rateLimit(*d) }},
		"loss":       {true, func() { loss(*d) }},
		"chaos":      {true, func() { chaos(*d) }},
		"soak":       {true, func() { soak(*soakTime) }},
		"shutdown":   {true, nil},
	}
	for _, name := range strings.Split(*run, ",") {
		scenario, ok := scenarios[name]
		if !ok {
			fatal(fmt.Errorf("unknown scenario %q", name))
		}
		fmt.Println("==", name)
		s := startServer(binary, logs, scenario.high)
		if name == "shutdown" {
			shutdown(s)
			continue
		}
		scenario.run()
		s.stop()
	}
	output, err := os.ReadFile(logs)
	fatal(err)
	for _, bad := range []string{"DATA RACE", "fatal error:", "connection panic"} {
		if n := strings.Count(string(output), bad); n > 0 {
			fail("server log contains %d × %q", n, bad)
		}
	}
	if failures > 0 {
		fmt.Printf("\n%d failures; server log: %s\n", failures, logs)
		os.Exit(1)
	}
	_ = os.RemoveAll(dir)
	fmt.Println("\nall scenarios passed")
}
