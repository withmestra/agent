// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// ErrForbiddenAddress is returned (wrapped) when a media URL leads to an address the cache will not fetch from.
var ErrForbiddenAddress = errors.New("cache: the address is on this machine or link-local")

// forbidden reports whether the cache must not connect to ip: this machine (loopback, unspecified) or a
// link-local address (which includes cloud metadata services). Private LAN ranges are allowed: signage media
// servers often live on the local network.
func forbidden(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast()
}

// NewHTTPClient returns the HTTP client the media cache should download with. It refuses to connect to
// loopback, unspecified and link-local addresses, checked on the address actually dialled (after DNS, and for
// every redirect), so a media URL cannot reach the agent's own local server or another service on this machine.
// proxy picks a proxy for a request (http.ProxyFromEnvironment in the agent); the proxy itself is the operator's
// choice and may be on this machine.
func NewHTTPClient(proxy func(*http.Request) (*url.URL, error)) *http.Client {
	var proxies sync.Map // host:port of proxies the transport has been told to use
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		if proxy == nil {
			return nil, nil
		}
		u, err := proxy(r)
		if u != nil {
			port := u.Port()
			if port == "" {
				port = map[string]string{"http": "80", "https": "443", "socks5": "1080"}[u.Scheme]
			}
			proxies.Store(net.JoinHostPort(u.Hostname(), port), true)
		}
		return u, err
	}
	plain := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || forbidden(ip) {
				return fmt.Errorf("%w: %s", ErrForbiddenAddress, host)
			}
			return nil
		}}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := proxies.Load(addr); ok {
			return plain.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: tr}
}
