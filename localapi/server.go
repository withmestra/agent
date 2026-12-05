// SPDX-License-Identifier: Apache-2.0

// Package localapi is the agent's local web server. It listens on the loopback interface only and does two
// things: it serves the installed app bundle at /app/, and it exposes the token-protected device API under
// /api/v1/ that the hosted app calls (see docs/device-api.md, which is the contract).
//
// Who may call it. Every request must carry a Host of 127.0.0.1:<port> or localhost:<port> (a page reached
// through a rebinding DNS name is refused). A request that carries an Origin must come from the server's own
// origin or from the configured app's origin; anything else is refused even with a valid token. The device API
// needs the bearer token; the token is handed to the app in the URL fragment, which no server ever sees.
package localapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/appbundle"
	"withmestra.com/agent/cache"
	"withmestra.com/agent/device"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/store"
	"withmestra.com/panels"
)

// PanelControl is the display panel the device API can read and command. The agent's panel controller
// implements it.
type PanelControl interface {
	Status(ctx context.Context) (panels.State, error)
	Do(ctx context.Context, command string, value string) error
}

// Options configure a Server. Bundle, Cache, Store and Ops are required for their endpoints to work; a nil one
// makes its endpoints answer 503 "unavailable". A nil Panel makes the panel endpoints answer 409 "no_panel".
type Options struct {
	Bundle *appbundle.Store
	Cache  *cache.Cache
	Store  *store.Store
	Ops    device.Ops
	Panel  PanelControl
	// AppOrigin is the origin (scheme://host[:port]) of the configured URL app. Pages from it may call the API
	// across origins. Empty for a bundle app or none. A full URL is reduced to its origin.
	AppOrigin string
	// Now is the clock for GET /api/v1/time. Default time.Now.
	Now func() time.Time
	// PortFile, when set, keeps the server's port across runs: Start listens on the port it names and writes the
	// port it got there. A bundle app's origin includes the port, so the browser storage of the app (and its
	// permissions) stays the same from one run to the next. Another port is picked only when the saved one is
	// taken.
	PortFile string
	// SystemZone names the zone the device is using when no zone has been configured with SetTimeZone. Default:
	// the zone of Now's location, the TZ variable, or /etc/localtime. It returns "" when it cannot tell.
	SystemZone func() string
}

// Server is the local server.
type Server struct {
	opts Options

	mu        sync.Mutex
	token     string
	tokenHash [sha256.Size]byte
	base      string // http://127.0.0.1:<port>
	port      string
	appOrigin string
	timeZone  string
	started   bool
}

// New returns a Server that has not started listening.
func New(opts Options) *Server {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Server{opts: opts, appOrigin: normalizeOrigin(opts.AppOrigin)}
	s.newToken()
	return s
}

// normalizeOrigin reduces a URL or origin to the form a browser sends in the Origin header, or "" when it is not
// an http(s) origin.
func normalizeOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host
}

func (s *Server) newToken() {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("localapi: no randomness: " + err.Error())
	}
	s.token = base64.RawURLEncoding.EncodeToString(b)
	s.tokenHash = sha256.Sum256([]byte(s.token))
}

// Token returns the bearer token for the current run. A new one is made each time the server starts.
func (s *Server) Token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

// SetTimeZone sets the IANA zone name (settings.timezone) that GET /api/v1/time reports. An empty, unknown or
// "Local" name means the device's own zone is reported instead. The name is checked once, here.
func (s *Server) SetTimeZone(name string) {
	if name == "Local" {
		name = ""
	}
	if name != "" {
		if _, err := time.LoadLocation(name); err != nil {
			name = ""
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timeZone = name
}

// zoneName is the zone GET /api/v1/time reports: the configured one, else the device's, else "".
func (s *Server) zoneName(now time.Time) string {
	s.mu.Lock()
	name := s.timeZone
	s.mu.Unlock()
	if name != "" {
		return name
	}
	if s.opts.SystemZone != nil {
		return s.opts.SystemZone()
	}
	return systemZone(now)
}

// systemZone names the zone the device is using, or "" when it cannot be resolved to a name.
func systemZone(now time.Time) string {
	if n := now.Location().String(); n != "Local" && n != "" {
		return n
	}
	if tz := os.Getenv("TZ"); tz != "" {
		tz = strings.TrimPrefix(tz, ":")
		if _, err := time.LoadLocation(tz); err == nil && tz != "Local" {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if _, after, ok := strings.Cut(target, "zoneinfo/"); ok {
			after = strings.TrimPrefix(strings.TrimPrefix(after, "posix/"), "right/")
			if _, err := time.LoadLocation(after); err == nil && after != "" && after != "Local" {
				return after
			}
		}
	}
	return ""
}

// SetAppOrigin changes the origin allowed to call the API across origins, when the configured app changes.
func (s *Server) SetAppOrigin(origin string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appOrigin = normalizeOrigin(origin)
}

// Start listens on 127.0.0.1 and serves until ctx ends: on the port saved in PortFile when it is free, otherwise
// on a free port, which it saves. It returns the base URL (http://127.0.0.1:<port>). The token is replaced by a
// new one.
func (s *Server) Start(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return "", errors.New("localapi: already started")
	}
	ln, err := s.listen()
	if err != nil {
		s.mu.Unlock()
		return "", fmt.Errorf("localapi: %w", err)
	}
	s.started = true
	s.newToken()
	s.port = fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	s.base = "http://127.0.0.1:" + s.port
	base := s.base
	s.mu.Unlock()

	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(shutCtx) != nil {
			srv.Close()
		}
	}()
	go srv.Serve(ln)
	return base, nil
}

// AppURL returns the address the kiosk browser should open for app, with the connection details the page needs in
// the fragment: #mestra-agent=<base64url of {"api":...,"token":...}>. For a bundle that is the local
// /app/index.html; for a URL app it is the configured URL (its own fragment, if any, is replaced). It returns ""
// for other kinds or before Start.
func (s *Server) AppURL(app protocol.App) string {
	s.mu.Lock()
	base, token := s.base, s.token
	s.mu.Unlock()
	if base == "" {
		return ""
	}
	payload, _ := json.Marshal(struct {
		API   string `json:"api"`
		Token string `json:"token"`
	}{base + "/api/v1", token})
	frag := "#mestra-agent=" + base64.RawURLEncoding.EncodeToString(payload)
	switch app.Kind {
	case protocol.AppBundle:
		return base + "/app/index.html" + frag
	case protocol.AppURL:
		u, err := url.Parse(app.URL)
		if err != nil {
			return ""
		}
		u.Fragment, u.RawFragment = "", ""
		return u.String() + frag
	}
	return ""
}

// ServeHTTP applies the Host and Origin rules, then routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	port, appOrigin := s.port, s.appOrigin
	s.mu.Unlock()

	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Add("Vary", "Origin")

	if r.Host != "127.0.0.1:"+port && r.Host != "localhost:"+port {
		writeError(w, http.StatusForbidden, "forbidden", "unexpected Host header")
		return
	}
	origin := r.Header.Get("Origin")
	cross := false
	if origin != "" {
		switch {
		case origin == "http://127.0.0.1:"+port || origin == "http://localhost:"+port:
		case appOrigin != "" && origin == appOrigin:
			cross = true
		default:
			writeError(w, http.StatusForbidden, "forbidden", "this origin may not use the device API")
			return
		}
	}
	if cross {
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges")
	}
	if r.Method == http.MethodOptions {
		if !cross {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "no preflight needed here")
			return
		}
		h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		h.Set("Access-Control-Max-Age", "600")
		if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
			h.Set("Access-Control-Allow-Private-Network", "true")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	switch p := r.URL.Path; {
	case p == "/offline":
		serveOffline(w, r)
	case p == "/app" || strings.HasPrefix(p, "/app/"):
		s.serveApp(w, r)
	case strings.HasPrefix(p, "/cache/"):
		s.servePublicCache(w, r, strings.TrimPrefix(p, "/cache/"))
	case strings.HasPrefix(p, "/api/v1/"):
		s.serveAPI(w, r, strings.TrimPrefix(p, "/api/v1/"))
	default:
		writeError(w, http.StatusNotFound, "not_found", "no such path")
	}
}

// offlinePage is the built-in page for what the screen has to say when there is no app to show: the pairing
// code, or that the device is waiting for the network. It reads what to say from the URL fragment and sets it as
// text.
//
//go:embed offline.html
var offlinePage []byte

// OfflineURL returns the address of the built-in status page with message (and, when it is not empty, a pairing
// code shown large) in the fragment. It returns "" before Start. The page needs no token and reflects nothing
// into markup, so a browser that cannot reach any other page can still show it.
func (s *Server) OfflineURL(message, code string) string {
	s.mu.Lock()
	base := s.base
	s.mu.Unlock()
	if base == "" {
		return ""
	}
	v := url.Values{}
	if message != "" {
		v.Set("message", message)
	}
	if code != "" {
		v.Set("code", code)
	}
	return base + "/offline#" + v.Encode()
}

func serveOffline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
	h.Set("Content-Length", strconv.Itoa(len(offlinePage)))
	if r.Method == http.MethodGet {
		w.Write(offlinePage)
	}
}

// authorized checks the bearer token in constant time.
func (s *Server) authorized(r *http.Request) bool {
	const prefix = "bearer "
	a := r.Header.Get("Authorization")
	if len(a) < len(prefix) || !strings.EqualFold(a[:len(prefix)], prefix) {
		return false
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(a[len(prefix):])))
	s.mu.Lock()
	want := s.tokenHash
	s.mu.Unlock()
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{code, msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// listen opens the listener on the saved port, or on a free one that is then saved. A port that cannot be saved
// only costs the next run its browser storage, so that error is not returned.
func (s *Server) listen() (net.Listener, error) {
	if s.opts.PortFile == "" {
		return net.Listen("tcp", "127.0.0.1:0")
	}
	if b, err := os.ReadFile(s.opts.PortFile); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p > 0 && p < 65536 {
			if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p))); err == nil {
				return ln, nil
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	tmp := s.opts.PortFile + ".tmp"
	if os.WriteFile(tmp, []byte(port+"\n"), 0o600) == nil {
		os.Rename(tmp, s.opts.PortFile)
	}
	return ln, nil
}
