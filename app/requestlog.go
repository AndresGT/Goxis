package goxis

import (
	"github.com/AndresGT/Goxis/engine"
	goxislog "github.com/AndresGT/Goxis/log"
	"net/url"
	"strings"
	"time"
)

func logRequest(request *engine.Request, status int, duration time.Duration) {
	goxislog.HTTPRequestWithID(request.Method, safeRequestURI(request.URL), status, remoteIP(request.RemoteAddr), duration, request.RequestID)
}

var sensitiveQueryKeys = map[string]struct{}{
	"token": {}, "jwt": {}, "access_token": {}, "accesstoken": {}, "refresh_token": {}, "refreshtoken": {}, "id_token": {},
	"password": {}, "passwd": {}, "secret": {}, "client_secret": {},
	"api_key": {}, "apikey": {}, "authorization": {},
}

func safeRequestURI(u *url.URL) string {
	if u == nil {
		return "/"
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil && u.RawQuery != "" {
		return u.EscapedPath() + "?[REDACTED]"
	}
	for key := range query {
		if _, sensitive := sensitiveQueryKeys[strings.ToLower(key)]; sensitive {
			query[key] = []string{"[REDACTED]"}
		}
	}
	uri := u.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	if encoded := query.Encode(); encoded != "" {
		uri += "?" + encoded
	}
	return uri
}
