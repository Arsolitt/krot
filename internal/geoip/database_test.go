package geoip

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func fixtureClient(ru, base string) *http.Client {
	client := downloadClient()
	client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
		var body string
		switch req.URL.String() {
		case ipverseURL:
			body = ru
		case baseURL:
			body = base
		default:
			return nil, errors.New("unexpected request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return client
}

func requestDB(t *testing.T, d *Database, method, etag string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "/geoip.dat", nil)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	w := httptest.NewRecorder()
	d.ServeHTTP(w, req)
	return w
}

func TestServeDatabase(t *testing.T) {
	var d Database
	if err := d.refresh(t.Context(), fixtureClient(ipverseRU, baseRU)); err != nil {
		t.Fatal(err)
	}
	want, err := replaceRU([]byte(baseRU), []byte(ipverseRU))
	if err != nil {
		t.Fatal(err)
	}
	get := requestDB(t, &d, http.MethodGet, "")
	if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), want) {
		t.Fatalf("GET: status %d, body %x, want %x", get.Code, get.Body.Bytes(), want)
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(want))
	for key, value := range map[string]string{
		"Etag":                   etag,
		"Content-Type":           "application/octet-stream",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "public, max-age=3600",
	} {
		if got := get.Header().Get(key); got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
	head := requestDB(t, &d, http.MethodHead, "")
	size := head.Header().Get("Content-Length")
	if head.Code != http.StatusOK || head.Body.Len() != 0 || size != strconv.Itoa(len(want)) {
		t.Errorf("HEAD: status %d, headers %v, body %x", head.Code, head.Header(), head.Body.Bytes())
	}
	cached := requestDB(t, &d, http.MethodGet, etag)
	if cached.Code != http.StatusNotModified || cached.Body.Len() != 0 {
		t.Errorf("conditional GET: status %d, body %x", cached.Code, cached.Body.Bytes())
	}
}

func TestFailedRefreshCannotExtendSnapshotLifetime(t *testing.T) {
	var d Database
	unavailable := func() {
		t.Helper()
		w := requestDB(t, &d, http.MethodGet, "")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "300" {
			t.Fatalf("unavailable: status %d, headers %v", w.Code, w.Header())
		}
	}
	unavailable()
	if err := d.refresh(t.Context(), fixtureClient(ipverseRU, baseRU)); err != nil {
		t.Fatal(err)
	}
	stale := *d.current.Load()
	stale.built = time.Now().Add(-6 * 24 * time.Hour)
	d.current.Store(&stale)
	before := requestDB(t, &d, http.MethodGet, "")
	if err := d.refresh(t.Context(), fixtureClient(ipverseRU, "invalid")); err == nil {
		t.Fatal("accepted invalid base database")
	}
	after := requestDB(t, &d, http.MethodGet, "")
	if after.Code != http.StatusOK || !bytes.Equal(after.Body.Bytes(), before.Body.Bytes()) {
		t.Fatal("failed refresh discarded last good database")
	}
	expired := *d.current.Load()
	expired.built = time.Now().Add(-7 * 24 * time.Hour)
	d.current.Store(&expired)
	if err := d.refresh(t.Context(), fixtureClient("invalid", baseRU)); err == nil {
		t.Fatal("accepted invalid IPverse data")
	}
	unavailable()
}

func TestDownloadBoundsAndStatus(t *testing.T) {
	const limit = 4
	client := fixtureClient("1234", "12345")
	if _, err := download(t.Context(), client, ipverseURL, limit); err != nil {
		t.Fatalf("exact limit: %v", err)
	}
	if _, err := download(t.Context(), client, baseURL, limit); err == nil {
		t.Fatal("accepted oversized response without Content-Length")
	}
	client.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusPartialContent, Body: http.NoBody}, nil
	})
	if _, err := download(t.Context(), client, baseURL, limit); err == nil {
		t.Fatal("accepted partial response")
	}
}

func TestDownloadRedirects(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		client := downloadClient()
		followed := false
		client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != baseURL {
				followed = true
				return nil, errors.New("transport failed at " + req.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": {scheme + "://cdn.example.org/file?signature=private"}},
				Body:       http.NoBody,
			}, nil
		})
		_, err := download(t.Context(), client, baseURL, baseLimit)
		if err == nil || strings.Contains(err.Error(), "private") || followed != (scheme == "https") {
			t.Errorf("%s redirect: followed=%t, error=%v", scheme, followed, err)
		}
	}
}
