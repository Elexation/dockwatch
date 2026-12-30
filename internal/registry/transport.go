package registry

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// maxLookupBytes caps the decompressed bytes one lookup reads across all its
// responses, tag pages included. The library reads tag lists without a limit,
// and a few hundred kilobytes of gzip can expand to gigabytes.
const maxLookupBytes = 8 << 20

var errTooLarge = fmt.Errorf("registry sent more than %d MiB", maxLookupBytes>>20)

// Both transports are shared by every lookup, for their connection pools. They
// are separate so a redirect cannot reuse a pooled connection to an internal
// host that a directly named registry opened.
var (
	directTransport   = remote.DefaultTransport
	redirectTransport = newRedirectTransport()
)

func newRedirectTransport() http.RoundTripper {
	t := remote.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   refuseInternal,
	}).DialContext
	return t
}

// guard is one lookup's transport. Image names come from agents, so a registry
// may be hostile: guard bounds what it can send, and stops it from redirecting
// the hub to an internal address or down to plain HTTP. A registry named
// directly may be internal, since self-hosted ones are.
type guard struct {
	left atomic.Int64
}

func newGuard() *guard {
	g := &guard{}
	g.left.Store(maxLookupBytes)
	return g
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	rt := directTransport
	if first := firstRequest(req); first != nil && first.URL.Host != req.URL.Host {
		rt = redirectTransport
	}
	if prev := req.Response; prev != nil && prev.Request != nil &&
		prev.Request.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return nil, errors.New("registry redirected from https to http")
	}
	// Behind a proxy the dialed address is the proxy's own, often an internal one.
	if proxy, err := http.ProxyFromEnvironment(req); err == nil && proxy != nil {
		rt = directTransport
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{ReadCloser: resp.Body, left: &g.left}
	return resp, nil
}

// firstRequest returns the request that started req's redirect chain, nil if
// req is not a redirect.
func firstRequest(req *http.Request) *http.Request {
	var first *http.Request
	for req.Response != nil && req.Response.Request != nil {
		req = req.Response.Request
		first = req
	}
	return first
}

// cappedBody fails a read once the lookup's shared budget is spent.
type cappedBody struct {
	io.ReadCloser
	left *atomic.Int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.left.Add(-int64(n)) < 0 {
		return 0, errTooLarge
	}
	return n, err
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// refuseInternal is a net.Dialer Control hook. It sees the resolved address, so
// a public name pointing at an internal host is refused too.
func refuseInternal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("parse dial address %q: %w", address, err)
	}
	if ip := ap.Addr().Unmap(); !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip) {
		return fmt.Errorf("registry redirected to internal address %s", ip)
	}
	return nil
}
