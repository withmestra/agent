// SPDX-License-Identifier: Apache-2.0

package localapi

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"withmestra.com/agent/cache"
	"withmestra.com/agent/device"
	"withmestra.com/agent/store"
	"withmestra.com/panels"
)

// maxBody bounds every request body: JSON bodies and stored values alike.
const maxBody = 64 << 10

var cacheID = regexp.MustCompile(`^[0-9a-f]{24}$`)

// readBody reads a request body of at most maxBody bytes. It answers 413 itself when the body is larger.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body is larger than 64 KiB")
		} else {
			writeError(w, http.StatusBadRequest, "bad_request", "could not read the request body")
		}
		return nil, false
	}
	return b, true
}

// readJSON decodes a JSON body into v; unknown fields are ignored.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	b, ok := readBody(w, r)
	if !ok {
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "the body is not valid JSON of the expected shape")
		return false
	}
	return true
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use "+allow+" for this path")
}

func unavailable(w http.ResponseWriter, what string) {
	writeError(w, http.StatusServiceUnavailable, "unavailable", what+" is not available on this agent")
}

// ErrNoPanel is what a PanelControl returns when no display panel is configured (the panel can change while the
// agent runs, so the control exists even then). The API answers it as 409 no_panel.
var ErrNoPanel = errors.New("no display panel is configured")

// deviceError maps an error from the device or the panel to a status and code.
func deviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNoPanel):
		writeError(w, http.StatusConflict, "no_panel", "no display panel is configured on this device")
	case errors.Is(err, device.ErrUnsupported), errors.Is(err, panels.ErrUnsupported):
		writeError(w, http.StatusNotImplemented, "unsupported", "this device cannot do that")
	case errors.Is(err, panels.ErrTimeout):
		writeError(w, http.StatusGatewayTimeout, "device_error", "the panel did not answer")
	default:
		writeError(w, http.StatusInternalServerError, "device_error", err.Error())
	}
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, rest string) {
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mestra-agent"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
		return
	}
	// Anything the API returns is for the calling page only.
	w.Header().Set("Cache-Control", "no-store")

	parts := strings.Split(rest, "/")
	switch parts[0] {
	case "device":
		if len(parts) == 1 {
			s.getDevice(w, r)
			return
		}
	case "time":
		if len(parts) == 1 {
			s.getTime(w, r)
			return
		}
	case "cache":
		switch {
		case len(parts) == 1:
			s.cacheRoot(w, r)
			return
		case len(parts) == 2:
			s.cacheDelete(w, r, parts[1])
			return
		case len(parts) == 3 && parts[2] == "file":
			s.cacheFile(w, r, parts[1])
			return
		}
	case "screenshot":
		if len(parts) == 1 {
			s.screenshot(w, r)
			return
		}
	case "volume":
		if len(parts) == 1 {
			s.volume(w, r)
			return
		}
	case "display":
		if len(parts) == 2 && parts[1] == "power" {
			s.displayPower(w, r)
			return
		}
	case "panel":
		if len(parts) == 1 {
			s.panel(w, r)
			return
		}
	case "store":
		if len(parts) == 2 {
			s.storeKey(w, r, parts[1])
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	if s.opts.Ops == nil {
		unavailable(w, "the device")
		return
	}
	out := struct {
		device.Info
		BundleVersion string `json:"bundle_version,omitempty"`
	}{Info: s.opts.Ops.Info()}
	if s.opts.Bundle != nil {
		if dir, v := s.opts.Bundle.Current(); dir != "" {
			out.BundleVersion = v
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getTime(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	now := s.opts.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"iso":      now.UTC().Format("2006-01-02T15:04:05.000Z"),
		"unix_ms":  now.UnixMilli(),
		"timezone": s.zoneName(now),
	})
}

type cacheItem struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	FileURL string `json:"file_url"`
}

func itemOf(e cache.Entry) cacheItem {
	return cacheItem{ID: e.ID, URL: e.URL, Size: e.Size, SHA256: e.SHA256, FileURL: "/cache/" + e.ID}
}

func (s *Server) cacheRoot(w http.ResponseWriter, r *http.Request) {
	if s.opts.Cache == nil {
		unavailable(w, "the media cache")
		return
	}
	switch r.Method {
	case http.MethodGet:
		items := []cacheItem{}
		for _, e := range s.opts.Cache.List() {
			items = append(items, itemOf(e))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodPost:
		var in struct {
			URL string `json:"url"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		u, err := url.Parse(in.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			writeError(w, http.StatusBadRequest, "bad_request", "url must be an absolute http or https URL")
			return
		}
		e, err := s.opts.Cache.Add(r.Context(), in.URL)
		if err != nil {
			writeError(w, http.StatusBadGateway, "download_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, itemOf(e))
	default:
		methodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) cacheDelete(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, "DELETE")
		return
	}
	if s.opts.Cache == nil {
		unavailable(w, "the media cache")
		return
	}
	if !cacheID.MatchString(id) {
		writeError(w, http.StatusBadRequest, "bad_request", "not a cache id")
		return
	}
	if err := s.opts.Cache.Delete(id); err != nil {
		writeError(w, http.StatusInternalServerError, "device_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) cacheFile(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	s.sendCached(w, r, id)
}

// servePublicCache serves /cache/{id} without a token, so a <video src> can use it. The id is
// derived from the media URL and is not a secret: a page that knows the URL can read the cached copy. Only cached
// files can be reached and there is no listing.
func (s *Server) servePublicCache(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	s.sendCached(w, r, id)
}

// sendCached serves one cached file with Range support. The file is opened now, so an entry evicted since it was
// listed is a clean 404.
func (s *Server) sendCached(w http.ResponseWriter, r *http.Request, id string) {
	if s.opts.Cache == nil || !cacheID.MatchString(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such cached file")
		return
	}
	p := s.opts.Cache.Path(id)
	if p == "" {
		writeError(w, http.StatusNotFound, "not_found", "no such cached file")
		return
	}
	f, err := os.Open(p)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such cached file")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "not_found", "no such cached file")
		return
	}
	var sum, ext string
	for _, e := range s.opts.Cache.List() {
		if e.ID == id {
			sum = e.SHA256
			if u, err := url.Parse(e.URL); err == nil {
				ext = path.Ext(u.Path)
			}
			break
		}
	}
	h := w.Header()
	if ct := contentType(ext); ct != "" {
		h.Set("Content-Type", ct)
	} // otherwise ServeContent sniffs
	if sum != "" {
		h.Set("ETag", `"`+sum+`"`)
	}
	h.Set("Cache-Control", "no-cache")
	// A cached HTML or SVG file must not run with this origin's powers; media is unaffected.
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (s *Server) screenshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.opts.Ops == nil {
		unavailable(w, "the device")
		return
	}
	png, err := s.opts.Ops.Screenshot(r.Context())
	if err != nil {
		deviceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(png)
}

func (s *Server) volume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodNotAllowed(w, "GET, PUT")
		return
	}
	if s.opts.Ops == nil {
		unavailable(w, "the device")
		return
	}
	if r.Method == http.MethodPut {
		var in struct {
			Volume *int `json:"volume"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if in.Volume == nil || *in.Volume < 0 || *in.Volume > 100 {
			writeError(w, http.StatusBadRequest, "bad_request", "volume must be a whole number from 0 to 100")
			return
		}
		if err := s.opts.Ops.SetVolume(r.Context(), *in.Volume); err != nil {
			deviceError(w, err)
			return
		}
	}
	v, err := s.opts.Ops.Volume(r.Context())
	if err != nil {
		deviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"volume": v})
}

func (s *Server) displayPower(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodNotAllowed(w, "GET, PUT")
		return
	}
	if s.opts.Ops == nil {
		unavailable(w, "the device")
		return
	}
	if r.Method == http.MethodPut {
		var in struct {
			On *bool `json:"on"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if in.On == nil {
			writeError(w, http.StatusBadRequest, "bad_request", `the body must be {"on": true} or {"on": false}`)
			return
		}
		if err := s.opts.Ops.SetDisplayPower(r.Context(), *in.On); err != nil {
			deviceError(w, err)
			return
		}
	}
	on, err := s.opts.Ops.DisplayPower(r.Context())
	if err != nil {
		deviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"on": on})
}

func (s *Server) panel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w, "GET, POST")
		return
	}
	if s.opts.Panel == nil {
		writeError(w, http.StatusConflict, "no_panel", "no display panel is configured on this device")
		return
	}
	if r.Method == http.MethodPost {
		var in struct {
			Command string `json:"command"`
			Value   string `json:"value"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.Command) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "command is required")
			return
		}
		if err := s.opts.Panel.Do(r.Context(), in.Command, in.Value); err != nil {
			deviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	st, err := s.opts.Panel.Status(r.Context())
	if err != nil {
		deviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"power": st.Power, "input": st.Input,
		"brightness": st.Brightness, "volume": st.Volume, "muted": st.Muted,
	})
}

func (s *Server) storeKey(w http.ResponseWriter, r *http.Request, key string) {
	switch r.Method {
	case http.MethodGet, http.MethodPut, http.MethodDelete:
	default:
		methodNotAllowed(w, "GET, PUT, DELETE")
		return
	}
	if s.opts.Store == nil {
		unavailable(w, "the store")
		return
	}
	if !store.ValidKey(key) {
		writeError(w, http.StatusBadRequest, "bad_key", "a key is 1 to 128 characters of A-Z a-z 0-9 . _ -")
		return
	}
	switch r.Method {
	case http.MethodGet:
		v, ok, err := s.opts.Store.Get(key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "device_error", err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no value for this key")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(v)
	case http.MethodPut:
		b, ok := readBody(w, r)
		if !ok {
			return
		}
		switch err := s.opts.Store.Put(key, b); {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, store.ErrTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "a value is at most 64 KiB")
		case errors.Is(err, store.ErrFull):
			writeError(w, http.StatusInsufficientStorage, "store_full", "the store holds at most 5 MiB")
		default:
			writeError(w, http.StatusInternalServerError, "device_error", err.Error())
		}
	case http.MethodDelete:
		if err := s.opts.Store.Delete(key); err != nil {
			writeError(w, http.StatusInternalServerError, "device_error", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// serveApp serves the current bundle's files. Paths are resolved inside the bundle directory with os.Root, so
// neither ".." nor a symlink can leave it; directories are never listed.
func (s *Server) serveApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	if s.opts.Bundle == nil {
		writeError(w, http.StatusNotFound, "no_app", "no app bundle is installed")
		return
	}
	dir, _ := s.opts.Bundle.Current()
	if dir == "" {
		writeError(w, http.StatusNotFound, "no_app", "no app bundle is installed")
		return
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/app"), "/")
	if rel == "" {
		rel = "index.html"
	}
	if strings.ContainsAny(rel, "\\\x00") || strings.HasSuffix(rel, "/") || !fs.ValidPath(rel) || rel == "." {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		writeError(w, http.StatusNotFound, "no_app", "no app bundle is installed")
		return
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	if ct := contentType(path.Ext(rel)); ct != "" {
		h.Set("Content-Type", ct)
	}
	http.ServeContent(w, r, rel, st.ModTime(), f)
}

// types covers what apps and media use, so the answer does not depend on the system's mime database (a minimal
// image has none).
var types = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".json": "application/json", ".map": "application/json",
	".webmanifest": "application/manifest+json", ".txt": "text/plain; charset=utf-8",
	".xml": "application/xml", ".wasm": "application/wasm",
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".gif": "image/gif", ".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
	".mp4": "video/mp4", ".m4v": "video/mp4", ".webm": "video/webm", ".ogv": "video/ogg", ".mov": "video/quicktime",
	".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".ogg": "audio/ogg", ".oga": "audio/ogg",
	".wav": "audio/wav", ".opus": "audio/opus", ".flac": "audio/flac",
}

// contentType returns the type for a file extension, or "" when unknown.
func contentType(ext string) string {
	ext = strings.ToLower(ext)
	if t, ok := types[ext]; ok {
		return t
	}
	if ext == "" {
		return ""
	}
	return mime.TypeByExtension(ext)
}
