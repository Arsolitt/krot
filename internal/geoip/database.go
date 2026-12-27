package geoip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	ipverseURL = "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru.json"
	baseURL    = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"

	ipverseLimit = 2 << 20
	baseLimit    = 32 << 20
	maxRedirects = 5
	fetchTimeout = 2 * time.Minute
	refreshEvery = 24 * time.Hour
	retryAfter   = 5 * time.Minute
	maxAge       = 7 * refreshEvery
)

// Database serves the last successful GeoIP build. Its zero value is ready for use.
type Database struct {
	current atomic.Pointer[snapshot]
}

type snapshot struct {
	built time.Time
	etag  string
	data  []byte
}

// Run refreshes the database immediately and then daily until ctx is canceled.
func (d *Database) Run(ctx context.Context, logger *slog.Logger) {
	client := downloadClient()
	for ctx.Err() == nil {
		delay := refreshEvery
		if err := d.refresh(ctx, client); err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.WarnContext(ctx, "GeoIP refresh failed", "error", err)
			delay = retryAfter
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func downloadClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func (d *Database) refresh(ctx context.Context, client *http.Client) error {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	ipverse, err := download(ctx, client, ipverseURL, ipverseLimit)
	if err != nil {
		return fmt.Errorf("IPverse: %w", err)
	}
	base, err := download(ctx, client, baseURL, baseLimit)
	if err != nil {
		return fmt.Errorf("download Loyalsoldier GeoIP: %w", err)
	}
	data, err := replaceRU(base, ipverse)
	if err != nil {
		return err
	}
	d.current.Store(&snapshot{built: time.Now(), etag: fmt.Sprintf(`"%x"`, sha256.Sum256(data)), data: data})
	return nil
}

func download(ctx context.Context, client *http.Client, source string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		// GitHub redirects to a signed URL, which net/http includes in its errors.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("download exceeds %d bytes", limit)
	}
	var body bytes.Buffer
	if resp.ContentLength > 0 {
		// Leave room for ReadFrom's final EOF probe without doubling the buffer.
		body.Grow(int(resp.ContentLength) + bytes.MinRead)
	}
	n, err := body.ReadFrom(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errors.New("reading download failed")
	}
	if n > limit {
		return nil, fmt.Errorf("download exceeds %d bytes", limit)
	}
	return body.Bytes(), nil
}

// ServeHTTP serves one immutable snapshot, never waiting on either upstream.
func (d *Database) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := d.current.Load()
	if s == nil || time.Since(s.built) >= maxAge {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter/time.Second)))
		http.Error(w, "GeoIP database unavailable", http.StatusServiceUnavailable)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("ETag", s.etag)
	h.Add("Link", `<https://creativecommons.org/licenses/by-sa/4.0/>; rel="license"`)
	h.Add("Link", `<https://www.maxmind.com/>; rel="via"; title="Includes GeoLite2 data created by MaxMind"`)
	http.ServeContent(w, r, "geoip.dat", s.built, bytes.NewReader(s.data))
}
