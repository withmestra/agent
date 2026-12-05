// SPDX-License-Identifier: Apache-2.0

// Package client is the device side of the agent protocol: one typed method per route.
//
// Every request except the start of pairing is signed with the device key. When the server answers that the
// request's timestamp is outside its clock window, the client works out the difference from the reply's Date
// header, retries the request once with the corrected timestamp, and keeps the correction for later requests.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/protocol"
)

// Errors a caller tests with errors.Is.
var (
	// ErrUnknownDevice: the server does not know the id the request was signed for. The caller decides what to
	// do; the client never changes any stored identity.
	ErrUnknownDevice = errors.New("client: the server does not know this device")
	// ErrPairExpired: the pairing code expired; start pairing again.
	ErrPairExpired = errors.New("client: the pairing code expired")
	// ErrBadReply: the server's reply does not follow the protocol.
	ErrBadReply = errors.New("client: the server's reply does not follow the protocol")
	// ErrNotFound: the server answered 404.
	ErrNotFound = errors.New("client: not found")
)

// StatusError is a reply the client does not turn into a result: an unexpected status, with the server's
// error code and message when the body had them.
type StatusError struct {
	Status  int
	Code    string
	Message string
}

func (e *StatusError) Error() string {
	s := fmt.Sprintf("client: server answered %d", e.Status)
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}

// Temporary reports whether trying again later can help: server errors, rate limits and timeouts.
func (e *StatusError) Temporary() bool {
	return e.Status >= 500 || e.Status == http.StatusTooManyRequests || e.Status == http.StatusRequestTimeout
}

const (
	maxJSONReply   = 1 << 20 // bytes read from any JSON reply; a config envelope's payload is at most 1 MiB decoded
	maxEnvelopeRep = 2 << 20 // an envelope carries up to 1 MiB base64url-encoded, about 1.4 MiB
	smallTimeout   = 30 * time.Second
	uploadTimeout  = 3 * time.Minute
)

// ValidateBaseURL checks a server URL: https, or http for a loopback host (a server on the same machine, for
// testing). It has a host and no credentials, path, query or fragment.
func ValidateBaseURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("server URL: no host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("server URL: must not carry credentials, a query or a fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("server URL: must not have a path; the protocol's routes start at /agent/v1")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); !(h == "localhost" || (ip != nil && ip.IsLoopback())) {
			return errors.New("server URL: http is allowed only for localhost; use https")
		}
	default:
		return errors.New("server URL: must start with https://")
	}
	return nil
}

// Client talks to one server as one device. It is safe for concurrent use.
type Client struct {
	base string
	key  ed25519.PrivateKey
	id   string
	now  func() time.Time

	mu     sync.Mutex
	offset time.Duration // added to now() for the timestamp of signed requests
	http   *http.Client
}

// New returns a client for the server at baseURL (scheme and host, no path). id is the
// device_id; it may be empty for a client that only pairs. now is the device clock.
func New(baseURL string, key ed25519.PrivateKey, id string, now func() time.Time) *Client {
	if now == nil {
		now = time.Now
	}
	c := &Client{base: strings.TrimRight(baseURL, "/"), key: key, id: id, now: now}
	c.SetProxy(http.ProxyFromEnvironment)
	return c
}

// SetProxy replaces the function that picks a proxy for a request. The default is http.ProxyFromEnvironment,
// which honours HTTPS_PROXY, HTTP_PROXY and NO_PROXY.
func (c *Client) SetProxy(proxy func(*http.Request) (*url.URL, error)) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = proxy
	c.mu.Lock()
	c.http = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a redirect would carry the signature to another place
	}}
	c.mu.Unlock()
}

// transport returns the current transport (for tests).
func (c *Client) transport() *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.http.Transport.(*http.Transport)
}

// BaseURL returns the server URL the client was made with.
func (c *Client) BaseURL() string { return c.base }

// PublicKey returns the device's public key.
func (c *Client) PublicKey() ed25519.PublicKey { return c.key.Public().(ed25519.PublicKey) }

// ClockOffset returns the correction added to the device clock for signed requests.
func (c *Client) ClockOffset() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offset
}

type request struct {
	method   string
	path     string // relative to the base path, with any query
	signID   string // empty: unsigned
	body     []byte
	ctype    string
	headers  map[string]string
	timeout  time.Duration
	maxReply int64
}

type reply struct {
	status int
	header http.Header
	body   []byte
	ts     int64 // the timestamp the request was signed with; 0 when unsigned
}

// do sends a request and returns the reply. A 401 clock reply is retried once with the offset implied by the
// reply's Date header.
func (c *Client) do(ctx context.Context, r request) (reply, error) {
	if r.timeout == 0 {
		r.timeout = smallTimeout
	}
	if r.maxReply == 0 {
		r.maxReply = maxJSONReply
	}
	rep, err := c.send(ctx, r)
	if err != nil || r.signID == "" || rep.status != http.StatusUnauthorized || errorCode(rep.body) != "clock" {
		return rep, err
	}
	date, derr := http.ParseTime(rep.header.Get("Date"))
	if derr != nil {
		return rep, nil
	}
	c.mu.Lock()
	c.offset = date.Sub(c.now())
	c.mu.Unlock()
	return c.send(ctx, r)
}

func (c *Client) send(ctx context.Context, r request) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	target := protocol.BasePath + r.path
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, c.base+target, body)
	if err != nil {
		return reply{}, fmt.Errorf("client: %w", err)
	}
	if r.ctype != "" {
		req.Header.Set("Content-Type", r.ctype)
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	var ts int64
	if r.signID != "" {
		c.mu.Lock()
		off := c.offset
		c.mu.Unlock()
		// The signature covers the request target exactly as it goes on the wire.
		ts = c.now().Add(off).Unix()
		req.Header.Set("Agent-Signature", protocol.SignRequest(c.key, r.signID, ts, r.method, req.URL.RequestURI(), r.body))
	}
	c.mu.Lock()
	hc := c.http
	c.mu.Unlock()
	resp, err := hc.Do(req)
	if err != nil {
		return reply{}, fmt.Errorf("client: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, r.maxReply+1))
	if err != nil {
		return reply{}, fmt.Errorf("client: read reply: %w", err)
	}
	if int64(len(b)) > r.maxReply {
		return reply{}, fmt.Errorf("client: reply is larger than %d bytes", r.maxReply)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: b, ts: ts}, nil
}

type errorReply struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func errorCode(body []byte) string {
	var e errorReply
	_ = json.Unmarshal(body, &e)
	return e.Error
}

// fail turns an unexpected reply into an error.
func fail(rep reply) error {
	var e errorReply
	_ = json.Unmarshal(rep.body, &e)
	switch {
	case rep.status == http.StatusUnauthorized && e.Error == "unknown_device":
		return ErrUnknownDevice
	case rep.status == http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, e.Message)
	}
	return &StatusError{Status: rep.status, Code: e.Error, Message: e.Message}
}

func decode(rep reply, v any) error {
	if err := json.Unmarshal(rep.body, v); err != nil {
		return fmt.Errorf("client: reply is not the expected JSON: %w", err)
	}
	return nil
}

func jsonBody(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // the protocol types always marshal
	}
	return b
}

// Pair starts pairing (POST /pair, unsigned).
func (c *Client) Pair(ctx context.Context, req protocol.PairRequest) (protocol.PairStarted, error) {
	rep, err := c.do(ctx, request{method: "POST", path: "/pair", body: jsonBody(req), ctype: "application/json"})
	if err != nil {
		return protocol.PairStarted{}, err
	}
	if rep.status != http.StatusCreated {
		return protocol.PairStarted{}, fail(rep)
	}
	var out protocol.PairStarted
	if err := decode(rep, &out); err != nil {
		return out, err
	}
	if err := out.Validate(); err != nil {
		return protocol.PairStarted{}, fmt.Errorf("%w: pairing reply: %v", ErrBadReply, err)
	}
	return out, nil
}

// PollPair asks whether the code has been claimed (GET /pair/{pair_id}). It returns the result and true once
// claimed, false while not. ErrPairExpired means the code expired.
func (c *Client) PollPair(ctx context.Context, pairID string) (protocol.PairResult, bool, error) {
	rep, err := c.do(ctx, request{method: "GET", path: "/pair/" + url.PathEscape(pairID), signID: pairID})
	if err != nil {
		return protocol.PairResult{}, false, err
	}
	switch {
	case rep.status == http.StatusAccepted:
		return protocol.PairResult{}, false, nil
	case rep.status == http.StatusOK:
		var out protocol.PairResult
		if err := decode(rep, &out); err != nil {
			return out, false, err
		}
		return out, true, nil
	case rep.status == http.StatusGone:
		return protocol.PairResult{}, false, ErrPairExpired
	}
	return protocol.PairResult{}, false, fail(rep)
}

// ConfigReply is the answer to GET /config. When NotModified is set the other fields are empty. When Removed
// is set, Envelope is the server's removal envelope (410) rather than a config. The envelope is not verified
// here: the caller checks it against the keys it pins.
type ConfigReply struct {
	NotModified bool
	Removed     bool
	Envelope    protocol.Envelope
	ETag        string
}

// Config fetches the config (GET /config), sending etag as If-None-Match when it is not empty.
func (c *Client) Config(ctx context.Context, etag string) (ConfigReply, error) {
	r := request{method: "GET", path: "/config", signID: c.id, maxReply: maxEnvelopeRep}
	if etag != "" {
		r.headers = map[string]string{"If-None-Match": etag}
	}
	rep, err := c.do(ctx, r)
	if err != nil {
		return ConfigReply{}, err
	}
	switch rep.status {
	case http.StatusNotModified:
		return ConfigReply{NotModified: true, ETag: etag}, nil
	case http.StatusOK:
		out := ConfigReply{ETag: rep.header.Get("ETag")}
		return out, decode(rep, &out.Envelope)
	case http.StatusGone:
		out := ConfigReply{Removed: true}
		return out, decode(rep, &out.Envelope)
	}
	return ConfigReply{}, fail(rep)
}

// HeartbeatReply is the server's 200 answer to a heartbeat: the signed envelope, not verified here, and the
// timestamp the request that got it was signed with (after a clock retry, the retry's). The caller opens the
// envelope with protocol.OpenCommands against the keys it pins, the device id and TS.
type HeartbeatReply struct {
	Envelope protocol.Envelope
	TS       int64
}

// Heartbeat posts the device status (POST /heartbeat) and returns the server's signed reply.
func (c *Client) Heartbeat(ctx context.Context, st protocol.Status) (HeartbeatReply, error) {
	rep, err := c.do(ctx, request{method: "POST", path: "/heartbeat", signID: c.id, ctype: "application/json",
		body: jsonBody(protocol.Heartbeat{Status: st}), maxReply: maxEnvelopeRep})
	if err != nil {
		return HeartbeatReply{}, err
	}
	if rep.status != http.StatusOK {
		return HeartbeatReply{}, fail(rep)
	}
	out := HeartbeatReply{TS: rep.ts}
	return out, decode(rep, &out.Envelope)
}

// Result posts a command's result (POST /commands/{id}/result). ErrNotFound means the server no longer holds
// the command.
func (c *Client) Result(ctx context.Context, commandID string, res protocol.CommandResult) error {
	rep, err := c.do(ctx, request{method: "POST", path: "/commands/" + url.PathEscape(commandID) + "/result",
		signID: c.id, ctype: "application/json", body: jsonBody(res)})
	if err != nil {
		return err
	}
	if rep.status != http.StatusNoContent {
		return fail(rep)
	}
	return nil
}

func (c *Client) upload(ctx context.Context, route, commandID, ctype string, data []byte, limit int) error {
	if len(data) > limit {
		return fmt.Errorf("client: upload is %d bytes, over the %d byte limit", len(data), limit)
	}
	rep, err := c.do(ctx, request{method: "PUT", path: "/" + route + "/" + url.PathEscape(commandID), signID: c.id,
		ctype: ctype, body: append([]byte{}, data...), timeout: uploadTimeout})
	if err != nil {
		return err
	}
	if rep.status != http.StatusNoContent {
		return fail(rep)
	}
	return nil
}

// UploadScreenshot uploads a PNG for a screenshot command (PUT /screenshots/{command_id}).
func (c *Client) UploadScreenshot(ctx context.Context, commandID string, png []byte) error {
	return c.upload(ctx, "screenshots", commandID, "image/png", png, protocol.MaxScreenshotBytes)
}

// UploadLogs uploads gzip-compressed logs for a logs command (PUT /logs/{command_id}).
func (c *Client) UploadLogs(ctx context.Context, commandID string, gz []byte) error {
	return c.upload(ctx, "logs", commandID, "application/gzip", gz, protocol.MaxLogBytes)
}

// Release asks for the release for a platform (GET /release). ok is false when there is none (204). The
// envelope is not verified here.
func (c *Client) Release(ctx context.Context, platform string) (env protocol.Envelope, ok bool, err error) {
	rep, err := c.do(ctx, request{method: "GET", path: "/release?platform=" + url.QueryEscape(platform),
		signID: c.id, maxReply: maxEnvelopeRep})
	if err != nil {
		return env, false, err
	}
	switch rep.status {
	case http.StatusNoContent:
		return env, false, nil
	case http.StatusOK:
		return env, true, decode(rep, &env)
	}
	return env, false, fail(rep)
}
