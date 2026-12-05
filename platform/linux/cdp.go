// SPDX-License-Identifier: Apache-2.0

// Package linux is the Linux side of the agent: it shows the app in Chromium running full screen under the cage
// kiosk compositor, as a systemd service, and carries out the machine operations the agent needs (reboot,
// screenshot, volume, display power) with the system's own tools.
//
// Nothing here runs a command by itself: every external program goes through a Runner, so tests substitute one
// and never touch the machine.
package linux

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

// maxDevToolsMessage bounds one DevTools reply. A full-screen PNG screenshot, base64-encoded, is the largest
// thing asked for; this leaves room for a very large display.
const maxDevToolsMessage = 64 << 20

var errNoPage = errors.New("linux: the browser has no page open")

// devTools talks to the browser's DevTools endpoint on the loopback interface: an HTTP request to find the page,
// then one WebSocket per call. A call is bounded by its context.
type devTools struct {
	// addr returns host:port of the DevTools endpoint; it is called for every call because the port is read
	// from the state directory.
	addr func() (string, error)
	http *http.Client
}

func newDevTools(addr func() (string, error)) *devTools {
	// The endpoint is on this machine: never send it through a proxy.
	return &devTools{addr: addr, http: &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}}
}

// pagePath finds the WebSocket path of the first open page.
func (d *devTools) pagePath(ctx context.Context, addr string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/json/list", nil)
	if err != nil {
		return "", err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("linux: DevTools answered %s", resp.Status)
	}
	var targets []struct {
		Type string `json:"type"`
		WS   string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&targets); err != nil {
		return "", fmt.Errorf("linux: DevTools target list: %w", err)
	}
	for _, t := range targets {
		if t.Type != "page" || t.WS == "" {
			continue
		}
		u, err := url.Parse(t.WS)
		if err != nil || u.Path == "" {
			continue
		}
		return u.RequestURI(), nil // only the path: the connection always goes to addr
	}
	return "", errNoPage
}

// call runs one DevTools method on the first page and returns its result.
func (d *devTools) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	addr, err := d.addr()
	if err != nil {
		return nil, err
	}
	path, err := d.pagePath(ctx, addr)
	if err != nil {
		return nil, err
	}
	ws, err := dialWS(ctx, addr, path)
	if err != nil {
		return nil, err
	}
	defer ws.close()
	stop := context.AfterFunc(ctx, ws.close) // unblocks a read or write when the context ends
	defer stop()

	const id = 1
	msg, err := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	if err := ws.writeText(msg); err != nil {
		return nil, ctxOr(ctx, err)
	}
	for {
		b, err := ws.readMessage()
		if err != nil {
			return nil, ctxOr(ctx, err)
		}
		var reply struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(b, &reply); err != nil || reply.ID != id {
			continue // an event, or not ours
		}
		if reply.Error != nil {
			return nil, fmt.Errorf("linux: DevTools %s: %s (%d)", method, reply.Error.Message, reply.Error.Code)
		}
		return reply.Result, nil
	}
}

func ctxOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// responsive asks the page to compute 1+1: an answer of 2 means the browser's page is running scripts.
func (d *devTools) responsive(ctx context.Context) error {
	res, err := d.call(ctx, "Runtime.evaluate", map[string]any{"expression": "1+1", "returnByValue": true})
	if err != nil {
		return err
	}
	var out struct {
		Result struct {
			Value float64 `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return fmt.Errorf("linux: DevTools evaluate: %w", err)
	}
	if len(out.Exception) > 0 || out.Result.Value != 2 {
		return errors.New("linux: the page did not compute 1+1")
	}
	return nil
}

// documentURL returns the address of the document the page shows, as the page itself sees it.
func (d *devTools) documentURL(ctx context.Context) (string, error) {
	res, err := d.call(ctx, "Runtime.evaluate", map[string]any{"expression": "location.href", "returnByValue": true})
	if err != nil {
		return "", err
	}
	var out struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return "", fmt.Errorf("linux: DevTools evaluate: %w", err)
	}
	return out.Result.Value, nil
}

// screenshot returns the page as a PNG.
func (d *devTools) screenshot(ctx context.Context) ([]byte, error) {
	res, err := d.call(ctx, "Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return nil, fmt.Errorf("linux: DevTools screenshot: %w", err)
	}
	png, err := base64.StdEncoding.DecodeString(out.Data)
	if err != nil || len(png) < 8 || string(png[:8]) != "\x89PNG\r\n\x1a\n" {
		return nil, errors.New("linux: DevTools returned no PNG")
	}
	return png, nil
}

// A minimal WebSocket client (RFC 6455): enough for DevTools, which sends whole text messages, and no more.

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsConn struct {
	c  net.Conn
	br *bufio.Reader
}

func dialWS(ctx context.Context, addr, path string) (*wsConn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	ws := &wsConn{c: c, br: bufio.NewReader(c)}
	stop := context.AfterFunc(ctx, ws.close) // the handshake is bounded too
	defer stop()
	fail := func(err error) (*wsConn, error) {
		c.Close()
		return nil, ctxOr(ctx, err)
	}
	keyRaw := make([]byte, 16)
	if _, err := rand.Read(keyRaw); err != nil {
		return fail(err)
	}
	key := base64.StdEncoding.EncodeToString(keyRaw)
	req := "GET " + path + " HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return fail(err)
	}
	resp, err := http.ReadResponse(ws.br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return fail(err)
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return fail(fmt.Errorf("linux: DevTools refused the WebSocket (%s)", resp.Status))
	}
	return ws, nil
}

func (w *wsConn) close() { w.c.Close() }

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// writeFrame sends one masked frame (a client must mask).
func (w *wsConn) writeFrame(op byte, payload []byte) error {
	hdr := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	_, err := w.c.Write(append(hdr, masked...))
	return err
}

func (w *wsConn) writeText(b []byte) error { return w.writeFrame(opText, b) }

// readMessage returns the next text or binary message, answering pings on the way.
func (w *wsConn) readMessage() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0F
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7F)
		switch n {
		case 126:
			var e [2]byte
			if _, err := io.ReadFull(w.br, e[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(e[:]))
		case 127:
			var e [8]byte
			if _, err := io.ReadFull(w.br, e[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(e[:])
		}
		if n > maxDevToolsMessage || uint64(len(msg))+n > maxDevToolsMessage {
			return nil, errors.New("linux: DevTools message too large (over " + strconv.Itoa(maxDevToolsMessage>>20) + " MiB)")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case opPing:
			if err := w.writeFrame(opPong, payload); err != nil {
				return nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			return nil, io.EOF
		case opText, opBinary, opContinuation:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("linux: DevTools sent a WebSocket frame of type %#x", op)
		}
	}
}
