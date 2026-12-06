package engine

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func parseRaw(raw string, c Config) (*Request, error) {
	r := bufio.NewReaderSize(strings.NewReader(raw), 16)
	req, err := readHead(r, c)
	if err != nil {
		return nil, err
	}
	if err = readBody(r, req, c); err != nil {
		return nil, err
	}
	return req, nil
}
func TestParserFraming(t *testing.T) {
	cases := []struct {
		name, raw, body string
		status          int
	}{
		{"get", "GET /a%2Fb?q=x HTTP/1.1\r\nHost: example.test\r\n\r\n", "", 0},
		{"length", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ndata", "data", 0},
		{"chunked", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n4;foo=\"a;b\"\r\ndata\r\n0\r\nX-Checksum: yes\r\n\r\n", "data", 0},
		{"absolute", "GET http://other.test/a HTTP/1.1\r\nHost: original.test\r\n\r\n", "", 0},
		{"asterisk", "OPTIONS * HTTP/1.1\r\nHost: test\r\n\r\n", "", 0},
		{"bare_lf", "GET / HTTP/1.1\nHost: test\n\n", "", 400},
		{"space_before_colon", "GET / HTTP/1.1\r\nHost : test\r\n\r\n", "", 400},
		{"fold", "GET / HTTP/1.1\r\nHost: test\r\n x: folded\r\n\r\n", "", 400},
		{"missing_host", "GET / HTTP/1.1\r\n\r\n", "", 400},
		{"duplicate_host", "GET / HTTP/1.1\r\nHost: test\r\nHost: test\r\n\r\n", "", 400},
		{"bad_host", "GET / HTTP/1.1\r\nHost: a/b\r\n\r\n", "", 400},
		{"cl_te", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "", 400},
		{"te_cl", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n", "", 400},
		{"duplicate_cl", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ndata", "", 400},
		{"cl_list", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4, 4\r\n\r\ndata", "", 400},
		{"cl_negative", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: -1\r\n\r\n", "", 400},
		{"cl_plus", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: +1\r\n\r\nx", "", 400},
		{"cl_overflow", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 99999999999999999999999\r\n\r\n", "", 400},
		{"te_gzip", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "", 501},
		{"te_duplicate", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", "", 400},
		{"te_parameter", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked;x=1\r\n\r\n", "", 400},
		{"chunk_plus", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\nx\r\n0\r\n\r\n", "", 400},
		{"chunk_overflow", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", "", 400},
		{"empty_extension", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n0;\r\n\r\n", "", 400},
		{"forbidden_trailer", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nTrailer: Content-Length\r\n\r\n0\r\n\r\n", "", 400},
		{"undeclared_trailer", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Foo: no\r\n\r\n", "", 400},
		{"fragment", "GET /#fragment HTTP/1.1\r\nHost: test\r\n\r\n", "", 400},
		{"bad_escape", "GET /%zz HTTP/1.1\r\nHost: test\r\n\r\n", "", 400},
		{"h2", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "", 505},
		{"h10", "GET / HTTP/1.0\r\n\r\n", "", 505},
		{"connect", "CONNECT test:443 HTTP/1.1\r\nHost: test\r\n\r\n", "", 501},
		{"expect", "POST / HTTP/1.1\r\nHost: test\r\nExpect: something\r\n\r\n", "", 417},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseRaw(tc.raw, DefaultConfig())
			if tc.status != 0 {
				if err == nil || protocolStatus(err) != tc.status {
					t.Fatalf("err=%v status=%d", err, protocolStatus(err))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(r.Body) != tc.body {
				t.Fatalf("body=%q", r.Body)
			}
			if tc.name == "absolute" && r.Host != "other.test" {
				t.Fatal("absolute authority ignored")
			}
			if tc.name == "get" && r.URL.RawPath != "/a%2Fb" {
				t.Fatal("escaped path lost")
			}
			if tc.name == "chunked" && r.Trailer.Get("X-Checksum") != "yes" {
				t.Fatal("lost trailer")
			}
		})
	}
}
func TestParserLimitsAndTruncation(t *testing.T) {
	c := DefaultConfig()
	c.MaxBodyBytes = 3
	for _, raw := range []string{"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ndata", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n"} {
		if _, e := parseRaw(raw, c); e == nil || protocolStatus(e) != 413 {
			t.Fatal(e)
		}
	}
	c = DefaultConfig()
	c.MaxHeaderFields = 1
	if _, e := parseRaw("GET / HTTP/1.1\r\nHost: test\r\nX: y\r\n\r\n", c); e == nil || protocolStatus(e) != 431 {
		t.Fatal(e)
	}
	c = DefaultConfig()
	c.MaxHeaderBytes = 40
	if _, e := parseRaw("GET / HTTP/1.1\r\nHost: "+strings.Repeat("a", 40)+"\r\n\r\n", c); e == nil || protocolStatus(e) != 431 {
		t.Fatal(e)
	}
	c = DefaultConfig()
	c.MaxRequestLineBytes = 16
	if _, e := parseRaw("GET /very-long-path HTTP/1.1\r\nHost: test\r\n\r\n", c); e == nil || protocolStatus(e) != 414 {
		t.Fatal(e)
	}
	c = DefaultConfig()
	c.MaxChunks = 1
	if _, e := parseRaw("POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n", c); e == nil || protocolStatus(e) != 413 {
		t.Fatal(e)
	}
	c = DefaultConfig()
	c.MaxChunkOverheadBytes = 3
	if _, e := parseRaw("POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n", c); e == nil || protocolStatus(e) != 413 {
		t.Fatal(e)
	}
	for _, raw := range []string{"GET / HTTP/1.1\r\nHost: test", "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nx", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx"} {
		_, e := parseRaw(raw, DefaultConfig())
		if e == nil || !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatalf("truncation accepted: %v", e)
		}
	}
}
func TestChunkExtensionSyntax(t *testing.T) {
	for _, v := range []string{"foo", "foo=bar", "foo=\"a;b\"; other=x", "foo=\"a\\\"b\"", "foo ; bar = baz"} {
		if !validChunkExtensions(v) {
			t.Errorf("valid rejected: %q", v)
		}
	}
	for _, v := range []string{";", "foo;", "=x", "foo=", "foo=\"unterminated", "foo=\"x\x00\"", "foo=(x)"} {
		if validChunkExtensions(v) {
			t.Errorf("invalid accepted: %q", v)
		}
	}
}

func FuzzRequestParser(f *testing.F) {
	for _, seed := range []string{"GET / HTTP/1.1\r\nHost: test\r\n\r\n", "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n", "GET / HTTP/1.1\nHost: test\n\n"} {
		f.Add([]byte(seed))
	}
	c := DefaultConfig()
	c.MaxHeaderBytes = 4096
	c.MaxRequestLineBytes = 1024
	c.MaxBodyBytes = 4096
	c.MaxChunkOverheadBytes = 4096
	c.MaxChunks = 128
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 16384 {
			t.Skip()
		}
		r := bufio.NewReaderSize(bytes.NewReader(raw), 32)
		req, err := readHead(r, c)
		if err == nil {
			err = readBody(r, req, c)
			if err == nil {
				if len(req.Body) > c.MaxBodyBytes || req.Host == "" || req.URL == nil {
					t.Fatal("parser invariant")
				}
			}
		}
	})
}
