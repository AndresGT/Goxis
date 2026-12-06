package engine

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type protocolError struct {
	status int
	reason string
	head   bool
}

func (e *protocolError) Error() string    { return e.reason }
func bad(status int, reason string) error { return &protocolError{status: status, reason: reason} }

// readLine requires CRLF and consumes a bounded number of bytes, including CRLF.
func readLine(r *bufio.Reader, budget *int, status int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > *budget {
			return nil, bad(status, "line limit")
		}
		*budget -= len(part)
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if len(line) < 2 || line[len(line)-2] != '\r' {
			return nil, bad(400, "CRLF required")
		}
		return line[:len(line)-2], nil
	}
}
func validToken(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}
func validValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 32 && v[i] != '\t' || v[i] == 127 {
			return false
		}
	}
	return true
}
func parseField(line []byte) (string, string, error) {
	pos := bytes.IndexByte(line, ':')
	if pos <= 0 {
		return "", "", bad(400, "invalid header")
	}
	name, value := string(line[:pos]), string(line[pos+1:])
	if !validToken(name) || !validValue(value) {
		return "", "", bad(400, "invalid field syntax")
	}
	return strings.ToLower(name), strings.Trim(value, " \t"), nil
}
func tokenList(values []string) ([]string, error) {
	var result []string
	for _, v := range values {
		for _, item := range strings.Split(v, ",") {
			item = strings.Trim(item, " \t")
			if !validToken(item) {
				return nil, bad(400, "invalid token list")
			}
			result = append(result, strings.ToLower(item))
		}
	}
	return result, nil
}
func validAuthority(host string) bool {
	if host == "" || strings.ContainsAny(host, " /\\?#@,\t\r\n") {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 33 || host[i] > 126 {
			return false
		}
	}
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 || net.ParseIP(host[1:end]) == nil {
			return false
		}
		suffix := host[end+1:]
		if suffix == "" {
			return true
		}
		if !strings.HasPrefix(suffix, ":") {
			return false
		}
		return validPort(suffix[1:])
	}
	if strings.ContainsAny(host, "[]") {
		return false
	}
	parts := strings.Split(host, ":")
	if len(parts) > 2 || parts[0] == "" {
		return false
	}
	for _, c := range parts[0] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return len(parts) == 1 || validPort(parts[1])
}
func validPort(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	_, e := strconv.ParseUint(v, 10, 16)
	return e == nil
}

func readHead(r *bufio.Reader, c Config) (request *Request, err error) {
	lineBudget := c.MaxRequestLineBytes
	line, err := readLine(r, &lineBudget, 414)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(string(line), " ")
	if len(parts) != 3 || !validToken(parts[0]) || parts[1] == "" {
		return nil, bad(400, "invalid request line")
	}
	// Preserve HEAD semantics even on a rejected header block/version.
	defer func() {
		if err != nil && parts[0] == "HEAD" {
			err = &protocolError{status: protocolStatus(err), reason: err.Error(), head: true}
		}
	}()
	if parts[2] != "HTTP/1.1" {
		if len(parts[2]) == 8 && strings.HasPrefix(parts[2], "HTTP/") && parts[2][5] >= '0' && parts[2][5] <= '9' && parts[2][6] == '.' && parts[2][7] >= '0' && parts[2][7] <= '9' {
			return nil, bad(505, "unsupported HTTP version")
		}
		return nil, bad(400, "invalid version")
	}
	for _, b := range []byte(parts[1]) {
		if b < 33 || b > 126 {
			return nil, bad(400, "invalid request target")
		}
	}
	req := &Request{Method: parts[0], RawTarget: parts[1], Header: make(Header), Trailer: make(Header), trailerNames: make(map[string]bool)}
	budget := c.MaxHeaderBytes - (c.MaxRequestLineBytes - lineBudget)
	for n := 0; ; n++ {
		line, err = readLine(r, &budget, 431)
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			break
		}
		if n >= c.MaxHeaderFields {
			return nil, bad(431, "too many fields")
		}
		name, value, e := parseField(line)
		if e != nil {
			return nil, e
		}
		req.Header.Add(name, value)
	}
	hosts := req.Header.Values("host")
	if len(hosts) != 1 || !validAuthority(hosts[0]) {
		return nil, bad(400, "exactly one valid Host required")
	}
	req.Host = hosts[0]
	if req.Method == "CONNECT" {
		return nil, bad(501, "CONNECT not implemented")
	}
	switch {
	case req.RawTarget == "*":
		if req.Method != "OPTIONS" {
			return nil, bad(400, "asterisk target requires OPTIONS")
		}
		req.URL = &url.URL{Path: "*"}
	case strings.HasPrefix(req.RawTarget, "/"):
		req.URL, err = url.ParseRequestURI(req.RawTarget)
		if err != nil || req.URL.Host != "" || req.URL.Fragment != "" || strings.Contains(req.RawTarget, "#") {
			return nil, bad(400, "invalid origin target")
		}
	default:
		req.URL, err = url.ParseRequestURI(req.RawTarget)
		if err != nil || req.URL == nil || req.URL.Opaque != "" || (req.URL.Scheme != "http" && req.URL.Scheme != "https") || !validAuthority(req.URL.Host) || req.URL.User != nil || strings.Contains(req.RawTarget, "#") {
			return nil, bad(400, "invalid absolute target")
		}
		// For absolute-form the target authority, not the Host field, is authoritative.
		req.Host = req.URL.Host
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
	}
	lengths := req.Header.Values("content-length")
	encodings := req.Header.Values("transfer-encoding")
	if len(lengths) > 0 && len(encodings) > 0 {
		return nil, bad(400, "ambiguous body framing")
	}
	if len(lengths) > 1 {
		return nil, bad(400, "duplicate content length")
	}
	if len(lengths) == 1 {
		v := lengths[0]
		if v == "" {
			return nil, bad(400, "empty content length")
		}
		for _, b := range []byte(v) {
			if b < '0' || b > '9' {
				return nil, bad(400, "invalid content length")
			}
		}
		req.length, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, bad(400, "content length overflow")
		}
		if req.length > int64(c.MaxBodyBytes) {
			return nil, bad(413, "body limit")
		}
	}
	if len(encodings) > 0 {
		codes, e := tokenList(encodings)
		if e != nil {
			return nil, e
		}
		if len(codes) == 0 || codes[len(codes)-1] != "chunked" {
			return nil, bad(400, "final request transfer coding must be chunked")
		}
		for _, code := range codes[:len(codes)-1] {
			if code == "chunked" {
				return nil, bad(400, "repeated chunked coding")
			}
		}
		if len(codes) != 1 {
			return nil, bad(501, "unsupported transfer coding")
		}
		req.chunked = true
	}
	connections, e := tokenList(req.Header.Values("connection"))
	if e != nil {
		return nil, e
	}
	for _, item := range connections {
		if item == "close" {
			req.close = true
		}
		if item == "content-length" || item == "transfer-encoding" || item == "host" {
			return nil, bad(400, "framing field nominated as hop-by-hop")
		}
	}
	expectations := req.Header.Values("expect")
	if len(expectations) > 0 {
		if len(expectations) != 1 || !strings.EqualFold(expectations[0], "100-continue") {
			return nil, bad(417, "unsupported expectation")
		}
		req.expectContinue = req.chunked || req.length > 0
	}
	trailers, e := tokenList(req.Header.Values("trailer"))
	if e != nil {
		return nil, e
	}
	if len(trailers) > 0 && !req.chunked {
		return nil, bad(400, "trailers require chunked body")
	}
	for _, name := range trailers {
		if forbiddenTrailer(name) {
			return nil, bad(400, "forbidden trailer")
		}
		req.trailerNames[name] = true
	}
	return req, nil
}
func forbiddenTrailer(name string) bool {
	switch name {
	case "content-length", "transfer-encoding", "host", "connection", "trailer", "expect", "authorization", "proxy-authorization", "cookie", "content-type", "content-encoding", "content-range", "range", "te", "upgrade":
		return true
	}
	return false
}
func readBody(r *bufio.Reader, req *Request, c Config) error {
	if !req.chunked {
		if req.length == 0 {
			return nil
		}
		req.Body = make([]byte, int(req.length))
		_, err := io.ReadFull(r, req.Body)
		return err
	}
	budget := c.MaxChunkOverheadBytes
	for chunks := 0; ; chunks++ {
		if chunks >= c.MaxChunks {
			return bad(413, "chunk count limit")
		}
		line, err := readLine(r, &budget, 413)
		if err != nil {
			return err
		}
		sizeText, ext, hasExtension := strings.Cut(string(line), ";")
		if hasExtension {
			sizeText = strings.TrimRight(sizeText, " \t")
			if ext == "" {
				return bad(400, "empty chunk extension")
			}
		}
		if sizeText == "" || !validChunkExtensions(ext) {
			return bad(400, "invalid chunk size or extension")
		}
		for _, b := range []byte(sizeText) {
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F') {
				return bad(400, "invalid hex chunk size")
			}
		}
		size, err := strconv.ParseUint(sizeText, 16, 63)
		if err != nil {
			return bad(400, "chunk size overflow")
		}
		if size > uint64(c.MaxBodyBytes-len(req.Body)) {
			return bad(413, "body limit")
		}
		if size == 0 {
			break
		}
		old := len(req.Body)
		req.Body = append(req.Body, make([]byte, int(size))...)
		if _, err = io.ReadFull(r, req.Body[old:]); err != nil {
			return err
		}
		var ending [2]byte
		if _, err = io.ReadFull(r, ending[:]); err != nil {
			return err
		}
		budget -= 2
		if budget < 0 {
			return bad(413, "chunk metadata limit")
		}
		if ending != [2]byte{'\r', '\n'} {
			return bad(400, "invalid chunk terminator")
		}
	}
	for n := 0; ; n++ {
		line, err := readLine(r, &budget, 413)
		if err != nil {
			return err
		}
		if len(line) == 0 {
			return nil
		}
		if n >= c.MaxHeaderFields {
			return bad(431, "too many trailers")
		}
		name, value, err := parseField(line)
		if err != nil {
			return err
		}
		if forbiddenTrailer(name) || !req.trailerNames[name] {
			return bad(400, "undeclared or forbidden trailer")
		}
		req.Trailer.Add(name, value)
	}
}

// Parse extension syntax without interpreting extensions or exposing them to handlers.
func validChunkExtensions(ext string) bool {
	if ext == "" {
		return true
	}
	for {
		ext = strings.TrimLeft(ext, " \t")
		i := 0
		for i < len(ext) && ext[i] != '=' && ext[i] != ';' && ext[i] != ' ' && ext[i] != '\t' {
			i++
		}
		if !validToken(ext[:i]) {
			return false
		}
		ext = strings.TrimLeft(ext[i:], " \t")
		if strings.HasPrefix(ext, "=") {
			ext = strings.TrimLeft(ext[1:], " \t")
			if strings.HasPrefix(ext, "\"") {
				ext = ext[1:]
				closed := false
				for len(ext) > 0 {
					b := ext[0]
					ext = ext[1:]
					if b == '"' {
						closed = true
						break
					}
					if b == '\\' {
						if len(ext) == 0 {
							return false
						}
						b = ext[0]
						ext = ext[1:]
					}
					if b < 32 && b != '\t' || b == 127 {
						return false
					}
				}
				if !closed {
					return false
				}
			} else {
				i = 0
				for i < len(ext) && ext[i] != ';' && ext[i] != ' ' && ext[i] != '\t' {
					i++
				}
				if !validToken(ext[:i]) {
					return false
				}
				ext = ext[i:]
			}
		}
		ext = strings.TrimLeft(ext, " \t")
		if ext == "" {
			return true
		}
		if ext[0] != ';' {
			return false
		}
		ext = ext[1:]
		if ext == "" {
			return false
		}
	}
}
func protocolStatus(err error) int {
	var p *protocolError
	if errors.As(err, &p) {
		return p.status
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return 408
	}
	return 400
}
func requestError(status int) string { return fmt.Sprintf("{\"error\":%q}\n", statusText(status)) }
