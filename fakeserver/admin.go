// SPDX-License-Identifier: Apache-2.0

package fakeserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"

	"withmestra.com/agent/protocol"
)

// The admin routes do what the helper methods do, over HTTP and as JSON, for the command line tool and for
// trying the agent by hand. They have no authentication. Do not put a Server on a network you do not trust.
//
//	GET  /admin/keys                       the server and release public keys
//	GET  /admin/pairs                      unclaimed pairing codes
//	POST /admin/claim                      {"code": "123456"}                -> {"device_id": "..."}
//	GET  /admin/devices                    every device with its last status
//	PUT  /admin/devices/{id}/config        {"app": {...}, "settings": {...}} -> {"seq": 2}
//	POST /admin/devices/{id}/commands      {"action": "volume", "args": {}}   -> {"id": "..."}
//	GET  /admin/devices/{id}/results       the results the device has posted
//	GET  /admin/uploads/{command_id}       the uploaded screenshot or logs, raw
//	PUT  /admin/release                    a release payload (signed with the release key)
//	POST /admin/rotate                     {"count": 1} makes new server keys -> {"server_keys": [...]}
func (s *Server) registerAdmin() {
	handle := func(pattern string, h http.HandlerFunc) { s.mux.HandleFunc(pattern, s.loopbackOnly(h)) }
	handle("GET /admin/keys", s.adminKeys)
	handle("GET /admin/pairs", s.adminPairs)
	handle("POST /admin/claim", s.adminClaim)
	handle("GET /admin/devices", s.adminDevices)
	handle("PUT /admin/devices/{id}/config", s.adminConfig)
	handle("POST /admin/devices/{id}/commands", s.adminQueue)
	handle("GET /admin/devices/{id}/results", s.adminResults)
	handle("GET /admin/uploads/{id}", s.adminUpload)
	handle("PUT /admin/release", s.adminRelease)
	handle("POST /admin/rotate", s.adminRotate)
}

// loopbackOnly refuses a request whose Host is not this machine's loopback name, unless the server was told to
// serve the admin routes to any host.
func (s *Server) loopbackOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.adminAnyHost {
			host := r.Host
			if hp, _, err := net.SplitHostPort(host); err == nil {
				host = hp
			}
			host = strings.Trim(host, "[]")
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				writeError(w, http.StatusForbidden, "bad_request", "the admin API answers only on a loopback host name")
				return
			}
		}
		h(w, r)
	}
}

func adminBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := readBody(w, r, protocol.MaxEnvelopePayload)
	if !ok {
		return false
	}
	if err := json.Unmarshal(body, v); err != nil {
		writeError(w, 400, "bad_request", err.Error())
		return false
	}
	return true
}

func adminFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnknownDevice), errors.Is(err, ErrUnknownCode):
		writeError(w, 404, "not_found", err.Error())
	case errors.Is(err, ErrCodeExpired):
		writeError(w, 410, "expired", err.Error())
	default:
		writeError(w, 400, "bad_request", err.Error())
	}
}

func (s *Server) adminKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"server_keys": encodeKeys(s.ServerPublicKeys()),
		"release_key": protocol.EncodePublicKey(s.ReleasePublicKey()),
	})
}

func (s *Server) adminPairs(w http.ResponseWriter, r *http.Request) {
	type row struct {
		PairID   string `json:"pair_id"`
		Code     string `json:"code"`
		Hostname string `json:"hostname"`
		Platform string `json:"platform"`
		Expires  int64  `json:"expires"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := []row{}
	for _, p := range s.codes {
		if s.now().Before(p.expires) {
			rows = append(rows, row{p.id, p.code, p.req.Hostname, p.req.Platform, p.expires.Unix()})
		}
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.Code, b.Code) })
	writeJSON(w, 200, rows)
}

func (s *Server) adminClaim(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !adminBody(w, r, &in) {
		return
	}
	id, err := s.Claim(in.Code)
	if err != nil {
		adminFail(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"device_id": id})
}

func (s *Server) adminDevices(w http.ResponseWriter, r *http.Request) {
	type row struct {
		DeviceID string           `json:"device_id"`
		Hostname string           `json:"hostname"`
		Platform string           `json:"platform"`
		Seq      int64            `json:"seq"`
		LastSeen int64            `json:"last_seen,omitempty"`
		Status   *protocol.Status `json:"status,omitempty"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := []row{}
	for _, d := range s.devices {
		x := row{DeviceID: d.id, Hostname: d.hostname, Platform: d.platform, Seq: d.seq, Status: d.status}
		if d.status != nil {
			x.LastSeen = d.lastSeen.Unix()
		}
		rows = append(rows, x)
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.DeviceID, b.DeviceID) })
	writeJSON(w, 200, rows)
}

func (s *Server) adminConfig(w http.ResponseWriter, r *http.Request) {
	var in struct {
		App      protocol.App      `json:"app"`
		Settings protocol.Settings `json:"settings"`
	}
	if !adminBody(w, r, &in) {
		return
	}
	// The admin route refuses what an agent would refuse; SetConfig itself does not.
	if err := (protocol.Config{DeviceID: "x", Seq: 1, App: in.App, Settings: in.Settings}).Validate(); err != nil {
		writeError(w, 400, "bad_request", err.Error())
		return
	}
	seq, err := s.SetConfig(r.PathValue("id"), in.App, in.Settings)
	if err != nil {
		adminFail(w, err)
		return
	}
	writeJSON(w, 200, map[string]int64{"seq": seq})
}

func (s *Server) adminQueue(w http.ResponseWriter, r *http.Request) {
	var c protocol.Command
	if !adminBody(w, r, &c) {
		return
	}
	if c.Action == "" {
		writeError(w, 400, "bad_request", "action is required")
		return
	}
	id, err := s.Queue(r.PathValue("id"), c)
	if err != nil {
		adminFail(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"id": id})
}

func (s *Server) adminResults(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	d := s.devices[r.PathValue("id")]
	s.mu.Unlock()
	if d == nil {
		adminFail(w, ErrUnknownDevice)
		return
	}
	res := s.Results(d.id)
	if res == nil {
		res = []protocol.CommandResult{}
	}
	writeJSON(w, 200, res)
}

func (s *Server) adminUpload(w http.ResponseWriter, r *http.Request) {
	b := s.Upload(r.PathValue("id"))
	if b == nil {
		writeError(w, 404, "not_found", "no upload for that command")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

func (s *Server) adminRelease(w http.ResponseWriter, r *http.Request) {
	var rel protocol.Release
	if !adminBody(w, r, &rel) {
		return
	}
	if err := rel.Validate(); err != nil {
		writeError(w, 400, "bad_request", err.Error())
		return
	}
	if err := s.PublishRelease(rel); err != nil {
		adminFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminRotate(w http.ResponseWriter, r *http.Request) {
	in := struct {
		Count int `json:"count"`
	}{Count: 1}
	if r.ContentLength != 0 && !adminBody(w, r, &in) {
		return
	}
	if in.Count < 1 || in.Count > protocol.MaxServerKeys {
		writeError(w, 400, "bad_request", "count must be 1 to 8")
		return
	}
	keys := make([]ed25519.PrivateKey, in.Count)
	for i := range keys {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			writeError(w, 500, "internal", err.Error())
			return
		}
		keys[i] = k
	}
	if err := s.RotateKeys(keys); err != nil {
		adminFail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"server_keys": encodeKeys(pubs(keys))})
}
