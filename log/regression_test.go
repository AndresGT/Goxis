package log

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestTerminalLevelsIgnoreThreshold(t *testing.T) {
	original := exitProcess
	t.Cleanup(func() { exitProcess = original })
	previous := GetDefault()
	t.Cleanup(func() { SetDefault(previous) })
	for min := LevelTrace; min <= LevelPanic; min++ {
		for _, format := range []Format{FormatText, FormatJSON} {
			for _, global := range []bool{false, true} {
				var out bytes.Buffer
				l := New(WithWriter(&out), WithLevel(min), WithFormat(format), WithColor(false))
				SetDefault(l)
				exits := 0
				exitProcess = func(code int) {
					exits++
					if code != 1 {
						t.Errorf("exit=%d", code)
					}
					if out.Len() == 0 {
						t.Error("exit before write")
					}
				}
				if global {
					Fatal("fatal")
				} else {
					l.Log(LevelFatal, "fatal")
				}
				if exits != 1 || !strings.Contains(out.String(), "fatal") {
					t.Fatalf("minimum=%v exits=%d output=%s", min, exits, out.String())
				}
				out.Reset()
				func() {
					defer func() {
						if v := recover(); v != "panic" {
							t.Errorf("panic=%v", v)
						}
					}()
					if global {
						Panic("panic")
					} else {
						l.Log(LevelPanic, "panic")
					}
				}()
				if !strings.Contains(out.String(), "panic") {
					t.Fatal("panic not written")
				}
			}
		}
	}
}

func TestFatalSubprocess(t *testing.T) {
	if os.Getenv("GOXIS_TEST_FATAL_CHILD") == "1" {
		New(WithLevel(LevelPanic), WithColor(false)).Fatal("fatal-child-marker")
		os.Exit(99)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFatalSubprocess$")
	cmd.Env = append(os.Environ(), "GOXIS_TEST_FATAL_CHILD=1")
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(output, []byte("fatal-child-marker")) {
		t.Fatalf("exit=%v output=%s", err, output)
	}
}

func TestTerminalActionsAfterWriterFailure(t *testing.T) {
	original := exitProcess
	t.Cleanup(func() { exitProcess = original })
	for _, panics := range []bool{false, true} {
		l := New(WithWriter(writerFunc(func([]byte) (int, error) {
			if panics {
				panic("writer failure")
			}
			return 0, errors.New("write failure")
		})))
		exits := 0
		exitProcess = func(int) { exits++ }
		func() {
			defer func() {
				v := recover()
				if panics && v != "writer failure" {
					t.Errorf("writer panic=%v", v)
				}
			}()
			l.Fatal("fatal")
		}()
		if exits != 1 {
			t.Fatalf("exits=%d", exits)
		}
		func() {
			defer func() {
				if v := recover(); v != "terminal panic" {
					t.Errorf("panic=%v", v)
				}
			}()
			l.Panic("terminal panic")
		}()
	}
}

func TestNilLoggerTerminalActions(t *testing.T) {
	original := exitProcess
	t.Cleanup(func() { exitProcess = original })
	exits := 0
	exitProcess = func(int) { exits++ }
	var l *Logger
	l.Fatal("fatal")
	if exits != 1 {
		t.Fatal("nil logger skipped termination")
	}
	defer func() {
		if recover() != "panic" {
			t.Fatal("nil logger skipped panic")
		}
	}()
	l.Panic("panic")
}

type brokenJSON struct{ panics bool }

func (v brokenJSON) MarshalJSON() ([]byte, error) {
	if v.panics {
		panic("SENSITIVE-PANIC")
	}
	return nil, errors.New("SENSITIVE-ERROR")
}

func TestJSONFallbackValidAndPrivate(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	cases := []any{make(chan int), func() {}, math.NaN(), math.Inf(1), complex(1, 2), cycle, brokenJSON{}, brokenJSON{true}, map[string]any{"nested": []any{make(chan int)}}}
	message := "control \x01 \x00 \n \t \\ 中文 <tag> \"" // arbitrary data, not hand-escaped JSON
	for i, value := range cases {
		for _, noTime := range []bool{false, true} {
			var out bytes.Buffer
			l := New(WithWriter(&out), WithFormat(FormatJSON))
			if noTime {
				l = New(WithWriter(&out), WithFormat(FormatJSON), WithTimeFormat(""))
			}
			l.ErrorWithFields(message, map[string]any{"bad": value, "secret": "SENSITIVE-FIELD"})
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("case=%d invalid JSON=%q err=%v", i, out.String(), err)
			}
			if got["message"] != message || got["level"] != "ERROR" || got["serialization_error"] == nil {
				t.Fatalf("fallback lost metadata: %#v", got)
			}
			if _, ok := got["fields"]; ok {
				t.Fatal("problematic fields retained")
			}
			if strings.Contains(out.String(), "SENSITIVE") {
				t.Fatal("fallback exposed rejected data")
			}
			_, hasTime := got["time"]
			if hasTime == noTime {
				t.Fatal("fallback timestamp policy")
			}
		}
	}
	// Even an invalid time in the internal formatter must produce valid JSON.
	if data := formatJSON(Record{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Message: message}); !json.Valid([]byte(data)) {
		t.Fatalf("invalid time fallback=%s", data)
	}
}

func TestJSONNestedFieldsAndSpecialStrings(t *testing.T) {
	var out bytes.Buffer
	l := New(WithWriter(&out), WithFormat(FormatJSON))
	l.InfoWithFields("quoted \" \\ \n \x00", map[string]any{"nested": map[string]any{"list": []any{true, 3, "é"}}})
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["fields"] == nil || got["serialization_error"] != nil {
		t.Fatal("valid fields discarded")
	}
}

func TestAccessLogFilteringMatrix(t *testing.T) {
	original := GetDefault()
	t.Cleanup(func() { SetDefault(original) })
	for min := LevelTrace; min <= LevelPanic; min++ {
		for _, format := range []Format{FormatText, FormatJSON} {
			for _, status := range []int{199, 200, 299, 300, 399, 400, 499, 500, 599} {
				for _, api := range []string{"instance", "instance_id", "global", "global_id"} {
					var out, extra bytes.Buffer
					l := New(WithWriter(&out), WithLevel(min), WithFormat(format), WithColor(false))
					l.AddWriter(&extra)
					SetDefault(l)
					switch api {
					case "instance":
						l.HTTPRequest("GET", "/items", status, "127.0.0.1", time.Millisecond)
					case "instance_id":
						l.HTTPRequestWithID("GET", "/items", status, "127.0.0.1", time.Millisecond, "req-42")
					case "global":
						HTTPRequest("GET", "/items", status, "127.0.0.1", time.Millisecond)
					case "global_id":
						HTTPRequestWithID("GET", "/items", status, "127.0.0.1", time.Millisecond, "req-42")
					}
					expected := LevelSuccess
					if status >= 500 {
						expected = LevelError
					} else if status >= 400 {
						expected = LevelWarn
					} else if status >= 300 {
						expected = LevelInfo
					}
					visible := expected >= min
					if (out.Len() > 0) != visible || out.String() != extra.String() {
						t.Fatalf("min=%v status=%d api=%s output=%q", min, status, api, out.String())
					}
					if visible && format == FormatJSON {
						var r Record
						if err := json.Unmarshal(out.Bytes(), &r); err != nil {
							t.Fatal(err)
						}
						if r.Level != expected.String() || r.Fields["status"] != float64(status) || r.Fields["method"] != "GET" || r.Fields["request_uri"] != "/items" {
							t.Fatalf("access fields changed: %+v", r)
						}
						if strings.HasSuffix(api, "_id") && r.Fields["request_id"] != "req-42" {
							t.Fatal("lost request ID")
						}
					}
				}
			}
		}
	}
}

func TestTimestampPolicy(t *testing.T) {
	for _, format := range []Format{FormatText, FormatJSON} {
		for _, access := range []bool{false, true} {
			for _, layout := range []string{"default", "", "2006"} {
				var out bytes.Buffer
				options := []Option{WithWriter(&out), WithFormat(format), WithColor(false)}
				if layout != "default" {
					options = append(options, WithTimeFormat(layout))
				}
				l := New(options...)
				if access {
					l.HTTPRequestWithID("GET", "/", 200, "local", time.Millisecond, "req")
				} else {
					l.Info("message")
				}
				if format == FormatJSON {
					var got map[string]any
					if e := json.Unmarshal(out.Bytes(), &got); e != nil {
						t.Fatal(e)
					}
					v, ok := got["time"]
					if ok != (layout != "") {
						t.Fatal("JSON timestamp policy", got)
					}
					if ok {
						if _, e := time.Parse(time.RFC3339Nano, v.(string)); e != nil {
							t.Fatal(e)
						}
					}
				} else if access {
					if layout == "" {
						if !strings.HasPrefix(out.String(), "[GOXIS] |") {
							t.Fatal(out.String())
						}
					} else {
						if !strings.HasPrefix(out.String(), "[GOXIS] "+time.Now().Format("2006/01/02")) {
							t.Fatal("historical access format changed", out.String())
						}
					}
				} else {
					if layout == "" && !strings.HasPrefix(out.String(), "[INFO]") {
						t.Fatal("timestamp not omitted")
					}
					if layout == "2006" && !strings.HasPrefix(out.String(), time.Now().Format("2006")+" [INFO]") {
						t.Fatal("custom layout ignored")
					}
					if layout == "default" && !strings.HasPrefix(out.String(), time.Now().Format("2006-01-02")) {
						t.Fatal("default timestamp changed")
					}
				}
			}
		}
	}
}

func TestWriterPanicUnlocksLogger(t *testing.T) {
	for _, extra := range []bool{false, true} {
		calls := 0
		writer := writerFunc(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				panic("writer")
			}
			return len(p), nil
		})
		l := New(WithWriter(io.Discard))
		detach := func() {}
		if extra {
			detach = l.AddWriter(writer)
		} else {
			l = New(WithWriter(writer))
		}
		func() {
			defer func() {
				if recover() != "writer" {
					t.Error("writer panic not propagated")
				}
			}()
			l.Info("first")
		}()
		done := make(chan struct{})
		go func() { defer close(done); detach(); l.Info("second"); l.AddWriter(io.Discard)() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("writer panic stranded mutex")
		}
	}
}
