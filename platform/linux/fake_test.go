// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The Linux kiosk: systemd units, Chromium policy files and unix file modes. It runs only on Linux (README,
// Platforms); macOS still runs these tests.

package linux

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"withmestra.com/agent/state"
)

// call is one program the code under test asked the Runner to run.
type call struct {
	Name string
	Args []string
}

func (c call) String() string { return c.Name + " " + strings.Join(c.Args, " ") }

// fakeRunner records every command and answers from a script; the answer for a command it has no entry for is
// empty output and no error.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []call
	answer func(c call) ([]byte, error)
	each   chan call // when set, every call is also sent here
}

func (f *fakeRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := call{name, append([]string(nil), args...)}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	ans, each := f.answer, f.each
	f.mu.Unlock()
	if each != nil {
		each <- c
	}
	if ans != nil {
		return ans(c)
	}
	return nil, nil
}

func (f *fakeRunner) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.String()
	}
	return out
}

func newState(t *testing.T) *state.Dir {
	t.Helper()
	d, err := state.Open(t.TempDir() + "/state")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fakeDevTools is a browser's DevTools endpoint: /json/list names one page, and the page's WebSocket answers
// calls. How it answers is chosen by the test.
type fakeDevTools struct {
	srv  *httptest.Server
	port int

	// NoPage makes /json/list empty.
	NoPage bool
	// Respond handles a call; the default answers Runtime.evaluate with 2 and screenshots with ScreenshotPNG.
	Respond func(c *srvWS, id int, method string)
	// ScreenshotPNG is what Page.captureScreenshot returns.
	ScreenshotPNG []byte
	// HRef is what the page answers for location.href; default about:blank.
	HRef atomic.Pointer[string]

	mu      sync.Mutex
	methods []string
	hold    chan struct{} // closed when the server is done; a silent handler waits for it
	// Seen has an entry for every method called, in order, as it arrives.
	Seen chan string
}

func newFakeDevTools(t *testing.T) *fakeDevTools {
	t.Helper()
	f := &fakeDevTools{hold: make(chan struct{}), Seen: make(chan string, 64)}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		if f.NoPage {
			io.WriteString(w, "[]")
			return
		}
		json.NewEncoder(w).Encode([]map[string]string{
			{"type": "service_worker", "webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/worker"},
			{"type": "page", "webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1"},
		})
	})
	mux.HandleFunc("/devtools/page/1", func(w http.ResponseWriter, r *http.Request) {
		ws, ok := upgrade(w, r)
		if !ok {
			return
		}
		defer ws.c.Close()
		for {
			msg, err := ws.read()
			if err != nil {
				return
			}
			var req struct {
				ID     int    `json:"id"`
				Method string `json:"method"`
				Params struct {
					Expression string `json:"expression"`
				} `json:"params"`
			}
			if json.Unmarshal(msg, &req) != nil {
				return
			}
			if req.Method == "Runtime.evaluate" && req.Params.Expression == "location.href" {
				f.Seen <- "location.href"
				href := "about:blank"
				if h := f.HRef.Load(); h != nil {
					href = *h
				}
				ws.reply(req.ID, map[string]any{"result": map[string]any{"type": "string", "value": href}})
				continue
			}
			f.mu.Lock()
			f.methods = append(f.methods, req.Method)
			f.mu.Unlock()
			f.Seen <- req.Method
			if f.Respond != nil {
				f.Respond(ws, req.ID, req.Method)
				continue
			}
			f.defaultRespond(ws, req.ID, req.Method)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(func() { close(f.hold); f.srv.Close() })
	u, _ := url.Parse(f.srv.URL)
	f.port, _ = strconv.Atoi(u.Port())
	return f
}

func (f *fakeDevTools) defaultRespond(ws *srvWS, id int, method string) {
	switch method {
	case "Runtime.evaluate":
		ws.reply(id, map[string]any{"result": map[string]any{"type": "number", "value": 2}})
	case "Page.captureScreenshot":
		ws.reply(id, map[string]any{"data": base64.StdEncoding.EncodeToString(f.ScreenshotPNG)})
	default:
		ws.replyError(id, -32601, "'"+method+"' wasn't found")
	}
}

func (f *fakeDevTools) wait() { <-f.hold }

// srvWS is the server end of a WebSocket.
type srvWS struct {
	c  net.Conn
	br *bufio.Reader
}

func upgrade(w http.ResponseWriter, r *http.Request) (*srvWS, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket", http.StatusBadRequest)
		return nil, false
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, false
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return nil, false
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
		base64.StdEncoding.EncodeToString(sum[:])+"\r\n\r\n")
	brw.Flush()
	return &srvWS{c: c, br: brw.Reader}, true
}

// read returns the next client message; the client's frames must be masked.
func (s *srvWS) read() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(s.br, h[:]); err != nil {
		return nil, err
	}
	if h[1]&0x80 == 0 {
		return nil, io.ErrUnexpectedEOF // an unmasked client frame is a protocol error
	}
	n := int(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		io.ReadFull(s.br, e[:])
		n = int(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		io.ReadFull(s.br, e[:])
		n = int(binary.BigEndian.Uint64(e[:]))
	}
	var mask [4]byte
	io.ReadFull(s.br, mask[:])
	p := make([]byte, n)
	if _, err := io.ReadFull(s.br, p); err != nil {
		return nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	if h[0]&0x0F == opClose {
		return nil, io.EOF
	}
	return p, nil
}

// frame writes one unmasked server frame.
func (s *srvWS) frame(first byte, p []byte) {
	hdr := []byte{first}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	s.c.Write(append(hdr, p...))
}

func (s *srvWS) text(p []byte) { s.frame(0x80|opText, p) }

func (s *srvWS) reply(id int, result any) {
	b, _ := json.Marshal(map[string]any{"id": id, "result": result})
	s.text(b)
}

func (s *srvWS) replyError(id, code int, msg string) {
	b, _ := json.Marshal(map[string]any{"id": id, "error": map[string]any{"code": code, "message": msg}})
	s.text(b)
}

// kioskFor returns a Kiosk over a fresh state directory whose DevTools port is the fake's, with a runner that
// answers "active" to is-active.
func kioskWith(t *testing.T, cfg KioskConfig) (*Kiosk, *fakeRunner) {
	t.Helper()
	r := &fakeRunner{answer: func(c call) ([]byte, error) {
		if len(c.Args) > 0 && c.Args[0] == "is-active" {
			return []byte("active\n"), nil
		}
		return nil, nil
	}}
	if cfg.State == nil {
		cfg.State = newState(t)
	}
	cfg.Runner = r.run
	return NewKiosk(cfg), r
}
