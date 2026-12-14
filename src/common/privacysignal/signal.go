package privacysignal

import (
	"context"
	"net/http"
	"strings"
)

type contextKey struct{}

// Signal identifies a browser privacy signal honored for one request.
type Signal string

const (
	GPC Signal = "gpc"
	DNT Signal = "dnt"
)

// FromRequest returns the privacy signal attached by server middleware.
func FromRequest(r *http.Request) Signal {
	if r == nil {
		return ""
	}
	signal, _ := r.Context().Value(contextKey{}).(Signal)
	return signal
}

// WithSignal attaches an honored privacy signal to the request lifecycle.
func WithSignal(r *http.Request, signal Signal) *http.Request {
	if r == nil || signal == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, signal))
}

// Detect returns the signal applicable to a request. GPC is always honored;
// DNT is honored only when explicitly enabled by the operator.
func Detect(r *http.Request, honorDNT bool) Signal {
	if r == nil {
		return ""
	}
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
		return GPC
	}
	if honorDNT && strings.TrimSpace(r.Header.Get("DNT")) == "1" {
		return DNT
	}
	return ""
}

// OptedOut reports whether an honored privacy signal applies to the request.
func OptedOut(r *http.Request) bool {
	return FromRequest(r) != ""
}
