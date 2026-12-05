// SPDX-License-Identifier: Apache-2.0

// Package fakeserver is an in-memory implementation of the server side of the agent protocol (PROTOCOL.md). It
// exists for tests, demos and for anyone who wants to try the agent without an account.
//
// A Server is an http.Handler. The protocol routes live under protocol.BasePath. Admin routes under /admin/ let
// a person (or a script) claim pairing codes, set configs, queue commands and read results; they are
// unauthenticated on purpose, so never expose a Server to an untrusted network. Tests can use the same
// operations as plain methods: Claim, SetConfig, Queue, Results, Upload, PublishRelease and RotateKeys.
package fakeserver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/protocol"
)

// PairCodeTTL is how long a pairing code can be claimed, measured on the server's clock.
const PairCodeTTL = 10 * time.Minute

// pollAfterS is the poll interval the server asks devices to use while pairing.
const pollAfterS = 5

// Request body limits for routes the protocol gives none for.
const (
	smallBodyLimit     = 1 << 20
	heartbeatBodyLimit = protocol.MaxEnvelopePayload
)

// Errors returned by the helper methods.
var (
	ErrUnknownCode   = errors.New("fakeserver: no such pairing code")
	ErrCodeExpired   = errors.New("fakeserver: pairing code expired")
	ErrUnknownDevice = errors.New("fakeserver: no such device")
)

// Options configures a Server. Nil keys are generated. Now defaults to time.Now; tests inject a fake clock.
type Options struct {
	// ServerKey signs configs. Its public key is what devices pin at pairing.
	ServerKey ed25519.PrivateKey
	// ServerKeys, if set, is the whole server key set (the first signs) and replaces ServerKey.
	ServerKeys []ed25519.PrivateKey
	// ReleaseKey signs release envelopes.
	ReleaseKey ed25519.PrivateKey
	// AdminAnyHost lets the admin routes answer requests whatever their Host header says. By default they
	// answer only 127.0.0.1, localhost and [::1], which stops a web page from reaching them through DNS
	// rebinding.
	AdminAnyHost bool
	// Now is the server's clock, used for the clock window, the Date header and pairing-code expiry.
	Now func() time.Time
	// OnRotate, if set, is called with the new server keys whenever RotateKeys changes them, so a command
	// can persist them.
	OnRotate func(keys []ed25519.PrivateKey)
}

// Server is the fake agent server. Create it with New.
type Server struct {
	now          func() time.Time
	onRotate     func([]ed25519.PrivateKey)
	adminAnyHost bool
	mux          *http.ServeMux

	mu         sync.Mutex
	serverKeys []ed25519.PrivateKey // current set; the first signs once devices have pinned it
	retired    []ed25519.PrivateKey // earlier sets, kept to sign the config that hands over to a new one
	releaseKey ed25519.PrivateKey
	pairs      map[string]*pairing // by pair id
	codes      map[string]*pairing // unclaimed pairs by code
	devices    map[string]*device
	commands   map[string]*command // by command id
	uploads    map[string][]byte
	releases   map[string]protocol.Envelope // by platform
}

type pairing struct {
	id        string
	code      string
	pub       ed25519.PublicKey
	req       protocol.PairRequest
	expires   time.Time
	deviceID  string // set once claimed
	claimedAt time.Time
}

// carriedConfig is a config that was served with server_keys.
type carriedConfig struct {
	keys []ed25519.PublicKey
	seq  int64
}

type device struct {
	id       string
	pub      ed25519.PublicKey
	platform string
	hostname string
	pinned   []ed25519.PublicKey // the server keys the device is known to hold
	config   protocol.Config
	carried  map[string]carriedConfig // etag -> the server keys, and seq, of each config issued with server_keys
	pinSeq   int64                    // seq of the carried config that last advanced pinned
	removed  bool                     // set by Remove: GET /config answers 410 with a removal
	etag     string
	seq      int64
	queue    []*command // in order queued
	results  []protocol.CommandResult
	status   *protocol.Status
	lastSeen time.Time
}

type command struct {
	protocol.Command
	device    string
	delivered bool
	done      bool
}

// New returns a Server. It panics only if the system's random source fails.
func New(opts Options) *Server {
	s := &Server{
		now:        opts.Now,
		onRotate:   opts.OnRotate,
		serverKeys: []ed25519.PrivateKey{opts.ServerKey},
		releaseKey: opts.ReleaseKey,
		pairs:      map[string]*pairing{},
		codes:      map[string]*pairing{},
		devices:    map[string]*device{},
		commands:   map[string]*command{},
		uploads:    map[string][]byte{},
		releases:   map[string]protocol.Envelope{},
	}
	if s.now == nil {
		s.now = time.Now
	}
	if len(opts.ServerKeys) > 0 {
		s.serverKeys = slices.Clone(opts.ServerKeys)
	} else if opts.ServerKey == nil {
		s.serverKeys = []ed25519.PrivateKey{newKey()}
	}
	s.adminAnyHost = opts.AdminAnyHost
	if s.releaseKey == nil {
		s.releaseKey = newKey()
	}
	s.mux = http.NewServeMux()
	b := protocol.BasePath
	s.mux.HandleFunc("POST "+b+"/pair", s.handlePair)
	s.mux.HandleFunc("GET "+b+"/pair/{pair_id}", s.handlePairPoll)
	s.mux.HandleFunc("GET "+b+"/config", s.handleConfig)
	s.mux.HandleFunc("POST "+b+"/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("POST "+b+"/commands/{id}/result", s.handleResult)
	s.mux.HandleFunc("PUT "+b+"/screenshots/{id}", s.handleUpload(protocol.MaxScreenshotBytes))
	s.mux.HandleFunc("PUT "+b+"/logs/{id}", s.handleUpload(protocol.MaxLogBytes))
	s.mux.HandleFunc("GET "+b+"/release", s.handleRelease)
	s.registerAdmin()
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, 404, "not_found", "") })
	return s
}

func newKey() ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func pubs(keys []ed25519.PrivateKey) []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, len(keys))
	for i, k := range keys {
		out[i] = pub(k)
	}
	return out
}

func encodeKeys(keys []ed25519.PublicKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = protocol.EncodePublicKey(k)
	}
	return out
}

// ServerPublicKeys returns the current server public keys, as devices pin them at pairing.
func (s *Server) ServerPublicKeys() []ed25519.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pubs(s.serverKeys)
}

// ReleasePublicKey returns the public key release envelopes are signed with.
func (s *Server) ReleasePublicKey() ed25519.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pub(s.releaseKey)
}

// ServeHTTP implements http.Handler. Every reply carries a Date header from the server's clock.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Date", s.now().UTC().Format(http.TimeFormat))
	s.mux.ServeHTTP(w, r)
}

// --- helper methods ---

// Claim claims a pairing code, as an operator would, and returns the new device's id. The device sees the
// claim on its next poll.
func (s *Server) Claim(code string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.codes[code]
	if p == nil {
		return "", ErrUnknownCode
	}
	if !s.now().Before(p.expires) {
		delete(s.codes, code)
		return "", ErrCodeExpired
	}
	delete(s.codes, code)
	d := &device{id: "dev-" + randomHex(8), pub: p.pub, platform: p.req.Platform, hostname: p.req.Hostname,
		pinned: pubs(s.serverKeys)}
	s.devices[d.id] = d
	p.deviceID = d.id
	p.claimedAt = s.now()
	// A new device starts with an empty config (no app) so it can fetch one straight away.
	if _, err := s.issueLocked(d, protocol.App{Kind: protocol.AppNone}, protocol.Settings{}); err != nil {
		panic(err)
	}
	return d.id, nil
}

// SetConfig replaces a device's app and settings and issues a new config with the next seq, which it returns.
// The values are not validated, so tests can send a config an agent should refuse.
func (s *Server) SetConfig(deviceID string, app protocol.App, settings protocol.Settings) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[deviceID]
	if d == nil {
		return 0, ErrUnknownDevice
	}
	return s.issueLocked(d, app, settings)
}

// issueLocked stores the device's next config. It is signed when served (see sealLocked), because which keys
// sign it and whether it carries server_keys depend on what the device is known to hold at that moment.
func (s *Server) issueLocked(d *device, app protocol.App, settings protocol.Settings) (int64, error) {
	cfg := protocol.Config{DeviceID: d.id, Seq: d.seq + 1, App: app, Settings: settings}
	payload, err := json.Marshal(cfg)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(payload)
	d.seq, d.config = cfg.Seq, cfg
	d.etag = `"` + hex.EncodeToString(sum[:8]) + `"`
	return cfg.Seq, nil
}

// sealLocked signs the device's current config. While the device is not known to hold the server's current
// keys, the config carries them and is signed by a key the device already pins; the device counts as holding
// them only when confirmCarried sees it present the ETag of a config served that way.
func (s *Server) sealLocked(d *device) (protocol.Envelope, error) {
	cfg := d.config
	signer := s.serverKeys[0]
	if current := pubs(s.serverKeys); !sameKeys(d.pinned, current) {
		cfg.ServerKeys = encodeKeys(current)
		signer = s.signerFor(d.pinned)
		if d.carried == nil {
			d.carried = map[string]carriedConfig{}
		}
		d.carried[d.etag] = carriedConfig{keys: current, seq: cfg.Seq}
	}
	return protocol.SealConfig(signer, cfg)
}

// replySignerLocked is the key a heartbeat reply is signed with: a current key once the device is known to hold
// the current set, otherwise one it already pins, as for configs during a rotation.
func (s *Server) replySignerLocked(d *device) ed25519.PrivateKey {
	if sameKeys(d.pinned, pubs(s.serverKeys)) {
		return s.serverKeys[0]
	}
	return s.signerFor(d.pinned)
}

// signerFor finds the private key (from the current or past sets) behind one of the keys a device pins.
func (s *Server) signerFor(pinned []ed25519.PublicKey) ed25519.PrivateKey {
	for _, k := range append(slices.Clone(s.retired), s.serverKeys...) {
		if slices.ContainsFunc(pinned, func(p ed25519.PublicKey) bool { return p.Equal(pub(k)) }) {
			return k
		}
	}
	return s.serverKeys[0]
}

func sameKeys(a, b []ed25519.PublicKey) bool {
	return slices.EqualFunc(a, b, func(x, y ed25519.PublicKey) bool { return x.Equal(y) })
}

// Queue queues a command for a device and returns its id (assigned when c.ID is empty). The next heartbeat
// delivers it, once.
func (s *Server) Queue(deviceID string, c protocol.Command) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[deviceID]
	if d == nil {
		return "", ErrUnknownDevice
	}
	if c.ID == "" {
		c.ID = "c-" + randomHex(6)
	}
	if err := c.Validate(); err != nil {
		return "", fmt.Errorf("fakeserver: %w", err)
	}
	if s.commands[c.ID] != nil {
		return "", fmt.Errorf("fakeserver: command id %q already used", c.ID)
	}
	cmd := &command{Command: c, device: deviceID}
	s.commands[c.ID] = cmd
	d.queue = append(d.queue, cmd)
	return c.ID, nil
}

// Results returns the command results a device has posted, in order.
func (s *Server) Results(deviceID string) []protocol.CommandResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.devices[deviceID]; d != nil {
		return slices.Clone(d.results)
	}
	return nil
}

// Upload returns the screenshot or log bytes a device uploaded for a command, or nil.
func (s *Server) Upload(commandID string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.uploads[commandID])
}

// Status returns the last status a device reported in a heartbeat, or nil.
func (s *Server) Status(deviceID string) *protocol.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.devices[deviceID]; d != nil && d.status != nil {
		st := *d.status
		return &st
	}
	return nil
}

// Remove removes a device the way a real server does: it stays known, so its signed requests still verify, and
// GET /config answers 410 with a removal envelope signed, when it is served, by a server key the device holds
// (see handleConfig). It then keeps answering that way.
func (s *Server) Remove(deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[deviceID]
	if d == nil {
		return ErrUnknownDevice
	}
	d.removed = true
	return nil
}

// PublishRelease signs r with the release key and offers it to devices of r.Platform. It is not validated.
func (s *Server) PublishRelease(r protocol.Release) error {
	if r.Platform == "" {
		return errors.New("fakeserver: release has no platform")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := protocol.SealRelease(s.releaseKey, r)
	if err != nil {
		return err
	}
	s.releases[r.Platform] = env
	return nil
}

// RotateKeys makes newKeys (one to protocol.MaxServerKeys) the server's key set. Every device gets a new
// config, signed by a key it already pins, that carries the new public keys. Configs keep carrying them, and
// stay signed by a key the device pins, until a request from the device shows it holds one (its If-None-Match
// names that config's ETag); only then does the server sign with the new first key.
func (s *Server) RotateKeys(newKeys []ed25519.PrivateKey) error {
	if len(newKeys) == 0 || len(newKeys) > protocol.MaxServerKeys {
		return fmt.Errorf("fakeserver: need 1 to %d keys", protocol.MaxServerKeys)
	}
	s.mu.Lock()
	s.retired = append(s.retired, s.serverKeys...)
	s.serverKeys = slices.Clone(newKeys)
	for _, d := range s.devices {
		if _, err := s.issueLocked(d, d.config.App, d.config.Settings); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	hook := s.onRotate
	s.mu.Unlock()
	if hook != nil {
		hook(slices.Clone(newKeys))
	}
	return nil
}

// --- HTTP plumbing ---

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: code, Message: msg})
}

// readBody reads at most limit bytes; a longer body gets a 413 and ok is false.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("body over %d bytes", limit))
		} else {
			writeError(w, 400, "bad_request", "cannot read the body")
		}
		return nil, false
	}
	return b, true
}

// requestTarget is the request target as the client sent it, the string the signature covers.
func requestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// verify checks the signature header against key and writes the 401 reply when it fails.
func (s *Server) verify(w http.ResponseWriter, r *http.Request, key ed25519.PublicKey, body []byte) bool {
	_, err := protocol.VerifyRequest(r.Header.Get("Agent-Signature"), key, r.Method, requestTarget(r), body, s.now())
	switch {
	case err == nil:
		return true
	case errors.Is(err, protocol.ErrClock):
		writeError(w, 401, "clock", err.Error())
	default:
		writeError(w, 401, "signature", err.Error())
	}
	return false
}

// authDevice reads the body (up to limit), finds the device the header names and verifies the request. It
// returns the device with s.mu held; the caller unlocks.
func (s *Server) authDevice(w http.ResponseWriter, r *http.Request, limit int64) (*device, []byte, bool) {
	body, ok := readBody(w, r, limit)
	if !ok {
		return nil, nil, false
	}
	id, err := protocol.HeaderID(r.Header.Get("Agent-Signature"))
	if err != nil {
		writeError(w, 401, "signature", err.Error())
		return nil, nil, false
	}
	s.mu.Lock()
	d := s.devices[id]
	if d == nil {
		s.mu.Unlock()
		writeError(w, 401, "unknown_device", "")
		return nil, nil, false
	}
	if !s.verify(w, r, d.pub, body) {
		s.mu.Unlock()
		return nil, nil, false
	}
	d.lastSeen = s.now()
	return d, body, true
}

func decodeJSON(body []byte, v any) error {
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	return nil
}

// --- protocol handlers ---

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, smallBodyLimit)
	if !ok {
		return
	}
	var req protocol.PairRequest
	if err := decodeJSON(body, &req); err != nil {
		writeError(w, 400, "bad_request", "body is not a pair request")
		return
	}
	key, err := protocol.ParsePublicKey(req.PublicKey)
	if err != nil {
		writeError(w, 400, "bad_request", "public_key: "+err.Error())
		return
	}
	if len(req.Platform) > 64 || len(req.AgentVersion) > 64 || len(req.Hostname) > 255 {
		writeError(w, 400, "bad_request", "a field is too long")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &pairing{id: randomHex(16), pub: key, req: req, expires: s.now().Add(PairCodeTTL)}
	for {
		p.code = randomCode()
		if s.codes[p.code] == nil {
			break
		}
	}
	s.pairs[p.id] = p
	s.codes[p.code] = p
	writeJSON(w, http.StatusCreated, protocol.PairStarted{PairID: p.id, Code: p.code, PollAfterS: pollAfterS})
}

// randomCode returns six random decimal digits.
func randomCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func (s *Server) handlePairPoll(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, smallBodyLimit)
	if !ok {
		return
	}
	pairID := r.PathValue("pair_id")
	if id, err := protocol.HeaderID(r.Header.Get("Agent-Signature")); err != nil || id != pairID {
		writeError(w, 401, "signature", "the header must name the pair id")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pairs[pairID]
	if p == nil {
		writeError(w, 401, "unknown_device", "")
		return
	}
	if !s.verify(w, r, p.pub, body) {
		return
	}
	switch {
	case p.deviceID != "":
		d := s.devices[p.deviceID]
		if d == nil { // removed since the claim
			writeError(w, 410, "expired", "")
			return
		}
		// The keys the device is known to hold. If the server rotated since the claim, the config carries
		// the new ones.
		keys := d.pinned
		writeJSON(w, 200, protocol.PairResult{DeviceID: d.id, ServerKeys: encodeKeys(keys)})
	case !s.now().Before(p.expires):
		writeError(w, 410, "expired", "the pairing code expired")
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.authDevice(w, r, smallBodyLimit)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	confirmCarried(d, r.Header.Get("If-None-Match"))
	if d.removed {
		// As for a config: sign with a key the device holds. A device whose If-None-Match names a config that
		// carried new keys has stored it, so it pins those keys and would refuse a removal signed with an old
		// one; any other device pins the set the server last saw confirmed.
		env, err := protocol.SealRemoval(s.signerFor(d.pinned), protocol.Removal{Removed: d.id})
		if err != nil {
			writeError(w, 500, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusGone, env)
		return
	}
	if matchesETag(r.Header.Get("If-None-Match"), d.etag) {
		w.Header().Set("ETag", d.etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", d.etag)
	env, err := s.sealLocked(d)
	if err != nil {
		writeError(w, 500, "internal", err.Error())
		return
	}
	writeJSON(w, 200, env)
}

// confirmCarried records that the device holds the server keys a config carried, once a request shows it has
// stored that config: its If-None-Match names the config's ETag. Serving the config proves nothing, since the
// reply can be lost or the device can refuse it, so until then the server keeps signing with keys the device
// already pins and keeps sending server_keys. The held set only moves forward, to the carried config with the
// highest seq among those named.
func confirmCarried(d *device, ifNoneMatch string) {
	var best carriedConfig
	for _, part := range strings.Split(ifNoneMatch, ",") {
		if c, ok := d.carried[strings.TrimSpace(part)]; ok && c.seq > best.seq {
			best = c
		}
	}
	// Never backwards: a stale ETag from before the last confirmed config says nothing new.
	if best.seq > d.pinSeq {
		d.pinned, d.pinSeq = best.keys, best.seq
	}
}

func matchesETag(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.TrimSpace(part) == etag {
			return true
		}
	}
	return false
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	d, body, ok := s.authDevice(w, r, heartbeatBodyLimit)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	var hb protocol.Heartbeat
	if err := decodeJSON(body, &hb); err != nil {
		writeError(w, 400, "bad_request", "body is not a heartbeat")
		return
	}
	ts, err := protocol.HeaderTS(r.Header.Get("Agent-Signature"))
	if err != nil { // authDevice verified the header, so this cannot happen
		writeError(w, 401, "signature", err.Error())
		return
	}
	d.status = &hb.Status
	reply := protocol.HeartbeatReply{DeviceID: d.id, TS: ts, Commands: []protocol.Command{}, ConfigETag: d.etag}
	for _, c := range d.queue {
		if len(reply.Commands) == protocol.MaxCommands {
			break // the rest go in the next heartbeat's reply
		}
		if !c.delivered && !c.done {
			c.delivered = true
			reply.Commands = append(reply.Commands, c.Command)
		}
	}
	env, err := protocol.SealCommands(s.replySignerLocked(d), reply)
	if err != nil {
		writeError(w, 500, "internal", err.Error())
		return
	}
	writeJSON(w, 200, env)
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request) {
	d, body, ok := s.authDevice(w, r, smallBodyLimit)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	c := s.commands[r.PathValue("id")]
	if c == nil || c.device != d.id {
		writeError(w, 404, "not_found", "not a command of this device")
		return
	}
	if c.done { // a repeat of a result already posted changes nothing
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var res protocol.CommandResult
	if err := decodeJSON(body, &res); err != nil {
		writeError(w, 400, "bad_request", "body is not a command result")
		return
	}
	c.done = true
	d.results = append(d.results, res)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpload(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, body, ok := s.authDevice(w, r, limit)
		if !ok {
			return
		}
		defer s.mu.Unlock()
		id := r.PathValue("id")
		if c := s.commands[id]; c == nil || c.device != d.id {
			writeError(w, 404, "not_found", "not a command of this device")
			return
		}
		s.uploads[id] = bytes.Clone(body)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request) {
	_, _, ok := s.authDevice(w, r, smallBodyLimit)
	if !ok {
		return
	}
	defer s.mu.Unlock()
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		writeError(w, 400, "bad_request", "platform is required")
		return
	}
	env, ok := s.releases[platform]
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, 200, env)
}
