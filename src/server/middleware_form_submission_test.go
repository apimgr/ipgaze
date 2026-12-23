package server

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFormSubmissionGuardReusesConcurrentResponse(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := FormSubmissionGuard(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(started)
		<-release
		w.Header().Set("Location", "/result")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "saved")
	}))
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("value=one"))
		r.RemoteAddr = "192.0.2.10:1234"
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, request())
		close(firstDone)
	}()
	<-started
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(second, request())
		close(secondDone)
	}()
	close(release)
	<-firstDone
	<-secondDone
	if calls.Load() != 1 {
		t.Fatalf("handler called %d times, want 1", calls.Load())
	}
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/result" || response.Body.String() != "saved" {
			t.Fatalf("unexpected response: status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestFormSubmissionGuardExpiresCompletedResponse(t *testing.T) {
	var calls atomic.Int32
	handler := formSubmissionGuardWithRetention(15*time.Millisecond, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func() {
		r := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("same"))
		r.RemoteAddr = "192.0.2.10:1234"
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	serve()
	serve()
	if calls.Load() != 1 {
		t.Fatalf("duplicate ran handler %d times, want 1", calls.Load())
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for calls.Load() != 2 {
		select {
		case <-deadline.C:
			t.Fatalf("expired request ran handler %d times, want 2", calls.Load())
		case <-ticker.C:
			serve()
		}
	}
}

func TestFormSubmissionKeySeparatesCallerPathAndBody(t *testing.T) {
	base := httptest.NewRequest(http.MethodPost, "/save", nil)
	base.RemoteAddr = "192.0.2.10:1234"
	key := formSubmissionKey(base, []byte("one"))

	differentBody := formSubmissionKey(base, []byte("two"))
	differentPath := base.Clone(base.Context())
	differentPath.URL.Path = "/other"
	differentHost := base.Clone(base.Context())
	differentHost.Host = "api.example.net"
	differentScheme := base.Clone(base.Context())
	differentScheme.TLS = &tls.ConnectionState{}
	differentCaller := base.Clone(base.Context())
	differentCaller.RemoteAddr = "192.0.2.11:1234"
	differentQuery := base.Clone(base.Context())
	differentQuery.URL.RawQuery = "mode=other"
	differentAuth := base.Clone(base.Context())
	differentAuth.Header.Set("Authorization", "Bearer token-two")
	differentContentType := base.Clone(base.Context())
	differentContentType.Header.Set("Content-Type", "application/json")
	differentAgent := base.Clone(base.Context())
	differentAgent.Header.Set("User-Agent", "different-client")
	differentCookie := base.Clone(base.Context())
	differentCookie.Header.Set("Cookie", "theme=light")
	if key == differentBody || key == formSubmissionKey(differentPath, []byte("one")) ||
		key == formSubmissionKey(differentHost, []byte("one")) ||
		key == formSubmissionKey(differentScheme, []byte("one")) ||
		key == formSubmissionKey(differentCaller, []byte("one")) ||
		key == formSubmissionKey(differentQuery, []byte("one")) ||
		key == formSubmissionKey(differentAuth, []byte("one")) ||
		key == formSubmissionKey(differentContentType, []byte("one")) ||
		key == formSubmissionKey(differentAgent, []byte("one")) ||
		key == formSubmissionKey(differentCookie, []byte("one")) {
		t.Fatal("submission keys must separate different bodies, paths, callers, queries, and request semantics")
	}
}

func TestFormSubmissionGuardCachesRecoveredPanicResponse(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	handler := FormSubmissionGuard(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.Header().Set("X-Partial", "must-not-escape")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "partial response")
		panic("secret panic detail")
	}))
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("same"))
		r.RemoteAddr = "192.0.2.10:1234"
		r.Header.Set("Accept", "application/json")
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, request())
		close(firstDone)
	}()
	<-started
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(second, request())
		close(secondDone)
	}()
	close(release)
	<-firstDone
	<-secondDone
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusInternalServerError || response.Body.String() == "" ||
			strings.Contains(response.Body.String(), "secret panic detail") ||
			strings.Contains(response.Body.String(), "partial response") ||
			response.Header().Get("X-Partial") != "" {
			t.Fatalf("unexpected recovered response: status=%d body=%q", response.Code, response.Body.String())
		}
	}
	if first.Code != second.Code || first.Body.String() != second.Body.String() || first.Header().Get("Content-Type") != second.Header().Get("Content-Type") {
		t.Fatalf("duplicate panic responses differ: first=%d %q, second=%d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
}
