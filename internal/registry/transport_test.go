package registry

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectToInternalHostRefused(t *testing.T) {
	var hits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(internal.Close)
	// Pool a connection to it first: a redirect must not ride on that either.
	host := strings.TrimPrefix(internal.URL, "http://")
	_, _ = New().ListTags(context.Background(), host+"/team/app")
	hits.Store(0)

	for _, path := range []string{"/v2/", "/v2/team/app/tags/list"} {
		reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				http.Redirect(w, r, internal.URL+"/admin", http.StatusFound)
			}
		}))
		t.Cleanup(reg.Close)
		if _, err := New().ListTags(context.Background(), strings.TrimPrefix(reg.URL, "http://")+"/team/app"); err == nil {
			t.Errorf("%s: ListTags followed a redirect to an internal host", path)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("internal host was requested %d times, want 0", n)
	}
}

func TestSameHostRedirectOnInternalRegistryWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/team/app/tags/list":
			http.Redirect(w, r, "/moved", http.StatusFound)
		case "/moved":
			_, _ = io.WriteString(w, `{"name":"team/app","tags":["1.0"]}`)
		}
	}))
	t.Cleanup(srv.Close)
	tags, err := New().ListTags(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/team/app")
	if err != nil || len(tags) != 1 {
		t.Errorf("ListTags = %v, %v; want [1.0]", tags, err)
	}
}

func TestRedirectDowngradeRefused(t *testing.T) {
	first := &http.Request{URL: &url.URL{Scheme: "https", Host: "r.example"}}
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "r.example"}, Response: &http.Response{Request: first}}
	if _, err := newGuard().RoundTrip(req); err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Errorf("err = %v, want the downgrade refused", err)
	}
}

func TestListTagsCapsDecompressedSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/team/app/tags/list" {
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, `{"tags":[""`)
		chunk := strings.Repeat(`,""`, 1<<16)
		for sent := 0; sent <= maxLookupBytes; sent += len(chunk) {
			_, _ = io.WriteString(zw, chunk)
		}
		_, _ = io.WriteString(zw, `]}`)
		_ = zw.Close()
	}))
	t.Cleanup(srv.Close)
	_, err := New().ListTags(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/team/app")
	if !errors.Is(err, errTooLarge) {
		t.Errorf("err = %v, want errTooLarge", err)
	}
}

func TestRefuseInternal(t *testing.T) {
	for addr, ok := range map[string]bool{
		"1.1.1.1:443":              true,
		"[2606:4700::1111]:443":    true,
		"127.0.0.1:80":             false,
		"10.0.0.5:80":              false,
		"192.168.1.1:80":           false,
		"169.254.169.254:80":       false,
		"100.64.0.1:80":            false,
		"0.0.0.0:80":               false,
		"[::1]:80":                 false,
		"[fe80::1%eth0]:80":        false,
		"[fd00::1]:80":             false,
		"[::ffff:192.168.1.1]:443": false,
	} {
		if err := refuseInternal("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("refuseInternal(%s) = %v, want allowed %v", addr, err, ok)
		}
	}
}
