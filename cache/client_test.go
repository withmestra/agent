// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The media client never connects to this machine or a link-local address, whatever name leads there.
func TestMediaClientRefusesLocalAddresses(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secret") }))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c := NewHTTPClient(nil)
	for _, target := range []string{
		srv.URL + "/x",                             // 127.0.0.1
		"http://localhost:" + u.Port() + "/x",      // a name that resolves to loopback
		"http://[::1]:" + u.Port() + "/x",          // IPv6 loopback
		"http://169.254.169.254/latest/meta-data/", // link-local (cloud metadata)
		"http://0.0.0.0:" + u.Port() + "/x",        // unspecified
	} {
		resp, err := c.Get(target)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: fetched", target)
			continue
		}
		if !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s: err %v, want ErrForbiddenAddress", target, err)
		}
	}

	// A redirect to this machine is refused too: the check is on every address dialled.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/x", http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	// The redirecting server is on loopback as well, so reach it through a proxy the operator configured (for
	// that host only); the redirect target is then dialled directly, and refused.
	pc := NewHTTPClient(func(r *http.Request) (*url.URL, error) {
		if r.URL.Host == "media.example" {
			return url.Parse(redir.URL)
		}
		return nil, nil
	})
	resp, err := pc.Get("http://media.example/a.mp4")
	if err == nil {
		resp.Body.Close()
		t.Fatal("followed a redirect to this machine")
	}
	if !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("redirect: err %v, want ErrForbiddenAddress", err)
	}
}

// A proxy is the operator's choice and may run on this machine; LAN addresses stay allowed.
func TestMediaClientAllowsAProxyAndTheLAN(t *testing.T) {
	t.Parallel()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "via proxy "+r.URL.String())
	}))
	t.Cleanup(proxy.Close)
	c := NewHTTPClient(func(*http.Request) (*url.URL, error) { return url.Parse(proxy.URL) })
	resp, err := c.Get("http://media.example/a.mp4")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "via proxy http://media.example/a.mp4") {
		t.Fatalf("body %q", b)
	}
	for _, ip := range []string{"10.0.0.5", "192.168.1.20", "172.16.4.4", "fd00::1", "203.0.113.9"} {
		if forbidden(net.ParseIP(ip)) {
			t.Errorf("%s refused", ip)
		}
	}
}
