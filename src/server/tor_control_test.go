package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/tor"
	"github.com/go-chi/chi/v5"
)

// stubTorController is an in-memory TorController used to exercise the
// loopback gate and the method check without a real Tor process.
type stubTorController struct {
	restarts     int
	regenerated  string
	applied      string
	imported     string
	vanityStart  string
	vanityBusy   bool
	vanityStops  int
	vanityActive bool
	applyErr     error
}

func (s *stubTorController) IsAvailable() bool { return true }
func (s *stubTorController) IsRunning() bool   { return true }
func (s *stubTorController) Status() string    { return "running" }
func (s *stubTorController) GetInfo() tor.Info {
	return tor.Info{Enabled: true, Running: true, Status: "running", Hostname: "stub.onion"}
}
func (s *stubTorController) GetControlStatus() tor.ControlStatus {
	return tor.ControlStatus{PID: 42, Version: "0.4.8.1", BootstrapPercent: 100, CircuitEstablished: true}
}
func (s *stubTorController) GetHostname() string { return "stub.onion" }
func (s *stubTorController) BackendPort() int    { return 9061 }
func (s *stubTorController) TorrcPath() string   { return "/config/tor/torrc" }
func (s *stubTorController) SiteDir() string     { return "/data/tor/site" }
func (s *stubTorController) Validate() error     { return nil }
func (s *stubTorController) Restart() error      { s.restarts++; return nil }
func (s *stubTorController) RegenerateAddress() (string, error) {
	s.regenerated = "regenerated.onion"
	return s.regenerated, nil
}
func (s *stubTorController) StartVanitySearch(prefix string, _ int) error {
	if s.vanityBusy {
		return fmt.Errorf("%w for prefix %q", tor.ErrVanitySearchRunning, s.vanityStart)
	}
	s.vanityStart = prefix
	return nil
}
func (s *stubTorController) StopVanitySearch() bool {
	s.vanityStops++
	return s.vanityActive
}
func (s *stubTorController) VanitySearchStatus() tor.VanityStatus {
	if s.vanityStart != "" {
		return tor.VanityStatus{State: tor.VanityStateRunning, Prefix: s.vanityStart, Workers: 2}
	}
	return tor.VanityStatus{State: tor.VanityStateIdle}
}
func (s *stubTorController) ApplyVanityAddress(address string) (string, error) {
	s.applied = address
	if s.applyErr != nil {
		return "", s.applyErr
	}
	return "applied.onion", nil
}
func (s *stubTorController) ImportKeys(srcDir string) (string, error) {
	s.imported = srcDir
	return "imported.onion", nil
}

// newTorControlTestRouter mounts only the Tor control routes on a bare chi
// router so the gate can be tested without the full server wiring.
func newTorControlTestRouter(tc TorController) http.Handler {
	s := &Server{TorControl: tc}
	s.SetOperatorToken("control-test-token")
	r := chi.NewRouter()
	s.registerTorControlRoutes(r)
	return r
}

func (s *Server) registerTorControlRoutes(r interface {
	Handle(pattern string, h http.Handler)
}) {
	for _, route := range s.torControlRouteDefinitions() {
		r.Handle(route.Path, torControlRouteHandler(route))
	}
}

// torControlRequestFor builds a request to path from remoteAddr.
func torControlRequestFor(method, path, remoteAddr, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer control-test-token")
	req.RemoteAddr = remoteAddr
	return req
}

func TestTorControlRequiresOperatorToken(t *testing.T) {
	router := newTorControlTestRouter(&stubTorController{})
	paths := map[string]string{
		"/server/tor/status":       http.MethodGet,
		"/server/tor/validate":     http.MethodPost,
		"/server/tor/restart":      http.MethodPost,
		"/server/tor/regenerate":   http.MethodPost,
		"/server/tor/vanity/start": http.MethodPost,
		"/server/tor/vanity/stop":  http.MethodPost,
		"/server/tor/vanity/apply": http.MethodPost,
		"/server/tor/import-keys":  http.MethodPost,
	}
	for path, method := range paths {
		for _, token := range []string{"", "wrong-token"} {
			req := torControlRequestFor(method, path, "127.0.0.1:5555", "")
			if token == "" {
				req.Header.Del("Authorization")
			} else {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s with token %q = %d, want concealed 404", method, path, token, rec.Code)
			}
		}
	}
}

func TestTorControlLoopbackGateRejectsRemote(t *testing.T) {
	router := newTorControlTestRouter(&stubTorController{})

	remotes := []string{"203.0.113.9:51000", "10.1.2.3:44444", "[2001:db8::1]:8443", "192.168.1.5:1234"}
	paths := map[string]string{
		"/server/tor/status":       http.MethodGet,
		"/server/tor/validate":     http.MethodPost,
		"/server/tor/restart":      http.MethodPost,
		"/server/tor/regenerate":   http.MethodPost,
		"/server/tor/vanity/start": http.MethodPost,
		"/server/tor/vanity/stop":  http.MethodPost,
		"/server/tor/vanity/apply": http.MethodPost,
		"/server/tor/import-keys":  http.MethodPost,
	}
	for path, method := range paths {
		for _, remote := range remotes {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, torControlRequestFor(method, path, remote, "{}"))
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s from %s = %d, want 404", method, path, remote, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "tor") {
				t.Errorf("%s %s from %s leaked route details: %s", method, path, remote, rec.Body.String())
			}
		}
	}
}

func TestTorControlLoopbackGateIgnoresProxyHeaders(t *testing.T) {
	router := newTorControlTestRouter(&stubTorController{})

	// A remote caller cannot spoof loopback with a forwarding header.
	req := torControlRequestFor(http.MethodGet, "/server/tor/status", "198.51.100.7:6000", "")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	req.Header.Set("X-Real-IP", "127.0.0.1")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("spoofed X-Forwarded-For got %d, want 404", rec.Code)
	}

	// A loopback caller is not blocked by a hostile forwarding header either.
	req = torControlRequestFor(http.MethodGet, "/server/tor/status", "127.0.0.1:5555", "")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback request with X-Forwarded-For got %d, want 200", rec.Code)
	}
}

func TestTorControlNoBodyEndpointsRejectRequestBodies(t *testing.T) {
	controller := &stubTorController{}
	router := newTorControlTestRouter(controller)
	for _, path := range []string{"/server/tor/validate", "/server/tor/restart", "/server/tor/vanity/stop"} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, path, "127.0.0.1:5555", `{"unexpected":true}`))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("body on %s returned %d, want 400", path, rec.Code)
			}
			if strings.Contains(rec.Body.String(), `"ok":true`) {
				t.Fatalf("body on %s was silently accepted: %s", path, rec.Body.String())
			}
		})
	}
	if controller.restarts != 0 {
		t.Fatalf("restart ran %d times for rejected requests", controller.restarts)
	}
}

func TestTorControlAcceptsLoopback(t *testing.T) {
	stub := &stubTorController{}
	router := newTorControlTestRouter(stub)

	for _, remote := range []string{"127.0.0.1:5555", "127.0.0.53:40000", "[::1]:5555"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, torControlRequestFor(http.MethodGet, "/server/tor/status", remote, ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /server/tor/status from %s = %d, want 200", remote, rec.Code)
		}
		var resp struct {
			OK   bool `json:"ok"`
			Data struct {
				Running            bool   `json:"running"`
				PID                int    `json:"pid"`
				Version            string `json:"version"`
				OnionAddress       string `json:"onion_address"`
				BootstrapPercent   int    `json:"bootstrap_percent"`
				CircuitEstablished bool   `json:"circuit_established"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode status body: %v", err)
		}
		if !resp.OK || !resp.Data.Running || resp.Data.PID != 42 || resp.Data.Version != "0.4.8.1" || resp.Data.OnionAddress != "stub.onion" || resp.Data.BootstrapPercent != 100 || !resp.Data.CircuitEstablished {
			t.Fatalf("unexpected status payload: %s", rec.Body.String())
		}
	}
}

func TestTorControlStatusSupportsHeadOnlyForLoopback(t *testing.T) {
	router := newTorControlTestRouter(&stubTorController{})
	server := httptest.NewServer(router)
	defer server.Close()
	getRequest, err := http.NewRequest(http.MethodGet, server.URL+"/server/tor/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	getRequest.Header.Set("Authorization", "Bearer control-test-token")
	get, err := http.DefaultClient.Do(getRequest)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, get.Body)
	_ = get.Body.Close()
	if get.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", get.StatusCode)
	}

	headRequest, err := http.NewRequest(http.MethodHead, server.URL+"/server/tor/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	headRequest.Header.Set("Authorization", "Bearer control-test-token")
	head, err := http.DefaultClient.Do(headRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(head.Body)
	_ = head.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if head.StatusCode != get.StatusCode {
		t.Fatalf("HEAD status = %d, GET status = %d", head.StatusCode, get.StatusCode)
	}
	for _, header := range []string{"Content-Type", "Content-Length"} {
		if got, want := head.Header.Get(header), get.Header.Get(header); got != want {
			t.Errorf("HEAD %s = %q, GET %s = %q", header, got, header, want)
		}
	}
	if len(body) != 0 {
		t.Errorf("HEAD returned body: %s", body)
	}

	remote := httptest.NewRecorder()
	router.ServeHTTP(remote, torControlRequestFor(http.MethodHead, "/server/tor/status", "198.51.100.7:6000", ""))
	if remote.Code != http.StatusNotFound {
		t.Errorf("remote HEAD status = %d, want 404", remote.Code)
	}
}

func TestTorControlWrongMethod(t *testing.T) {
	router := newTorControlTestRouter(&stubTorController{})

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/server/tor/status"},
		{http.MethodGet, "/server/tor/restart"},
		{http.MethodGet, "/server/tor/regenerate"},
		{http.MethodDelete, "/server/tor/validate"},
		{http.MethodPut, "/server/tor/vanity/start"},
		{http.MethodGet, "/server/tor/vanity/stop"},
		{http.MethodGet, "/server/tor/vanity/apply"},
		{http.MethodGet, "/server/tor/import-keys"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, torControlRequestFor(c.method, c.path, "127.0.0.1:5555", ""))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", c.method, c.path, rec.Code)
		}
	}
}

func TestTorControlWithoutControllerIsNotFound(t *testing.T) {
	s := &Server{}
	r := chi.NewRouter()
	s.registerTorControlRoutes(r)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, torControlRequestFor(http.MethodGet, "/server/tor/status", "127.0.0.1:5555", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status with no controller = %d, want 404", rec.Code)
	}
}

func TestTorControlActionsReachController(t *testing.T) {
	stub := &stubTorController{}
	router := newTorControlTestRouter(stub)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/restart", "127.0.0.1:5555", ""))
	if rec.Code != http.StatusOK || stub.restarts != 1 {
		t.Fatalf("restart: code=%d restarts=%d", rec.Code, stub.restarts)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/vanity/start", "127.0.0.1:5555", `{"prefix":"abc","workers":2}`))
	if rec.Code != http.StatusAccepted || stub.vanityStart != "abc" {
		t.Fatalf("vanity start: code=%d prefix=%q", rec.Code, stub.vanityStart)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/import-keys", "127.0.0.1:5555", `{"path":"/keys","confirm":true}`))
	if rec.Code != http.StatusOK || stub.imported != "/keys" {
		t.Fatalf("import-keys: code=%d path=%q", rec.Code, stub.imported)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/import-keys", "127.0.0.1:5555", `{"confirm":true}`))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import-keys with no path = %d, want 422", rec.Code)
	}
}

func TestTorVanityStopHandler(t *testing.T) {
	stub := &stubTorController{vanityActive: true}
	router := newTorControlTestRouter(stub)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/vanity/stop", "127.0.0.1:5555", ""))
	if rec.Code != http.StatusOK || stub.vanityStops != 1 {
		t.Fatalf("vanity stop: code=%d stops=%d", rec.Code, stub.vanityStops)
	}
	if !strings.Contains(rec.Body.String(), `"stopped": true`) {
		t.Fatalf("vanity stop body = %s, want stopped=true", rec.Body.String())
	}

	// Stopping with nothing running is a no-op, not an error.
	stub.vanityActive = false
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/vanity/stop", "127.0.0.1:5555", ""))
	if rec.Code != http.StatusOK || stub.vanityStops != 2 {
		t.Fatalf("idle vanity stop: code=%d stops=%d", rec.Code, stub.vanityStops)
	}
	if !strings.Contains(rec.Body.String(), `"stopped": false`) {
		t.Fatalf("idle vanity stop body = %s, want stopped=false", rec.Body.String())
	}
}

func TestTorVanityApplyUnknownCandidateIsValidationFailure(t *testing.T) {
	stub := &stubTorController{applyErr: fmt.Errorf("no vanity candidate matches %q", "missing")}
	router := newTorControlTestRouter(stub)
	request := torControlRequestFor(http.MethodPost, "/server/tor/vanity/apply", "127.0.0.1:5555", `{"address":"missing","confirm":true}`)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, request)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown candidate returned %d, want 422: %s", rec.Code, rec.Body.String())
	}
	var response struct {
		Error   string `json:"error"`
		Details struct {
			Field string `json:"field"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode unknown-candidate response: %v", err)
	}
	if response.Error != "VALIDATION_FAILED" {
		t.Errorf("unknown-candidate error = %q, want VALIDATION_FAILED", response.Error)
	}
	if response.Details.Field != "address" {
		t.Errorf("unknown-candidate field = %q, want address", response.Details.Field)
	}
}

func TestTorVanityStartConflict(t *testing.T) {
	stub := &stubTorController{vanityBusy: true, vanityStart: "abc"}
	router := newTorControlTestRouter(stub)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, torControlRequestFor(http.MethodPost, "/server/tor/vanity/start", "127.0.0.1:5555", `{"prefix":"xyz"}`))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second vanity start = %d, want 409", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `abc`) {
		t.Fatalf("conflict body = %s, want the running prefix", rec.Body.String())
	}
}
