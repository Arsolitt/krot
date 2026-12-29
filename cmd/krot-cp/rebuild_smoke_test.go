package main

// End-to-end smoke of the subscription re-builder wiring: the /rebuild form
// posts through the control plane's own handler chain and returns a link
// whose /rbr endpoint serves the rewritten subscription.
//
// The transport half is deliberately stubbed at the upstream.Fetcher seam:
// the fetcher's SSRF guard rejects loopback by design, so a live upstream
// cannot be served from a test binary. Everything on the control-plane side
// of the seam is the real code — the web handlers, the sealed token, the
// rebuild handler, the rewriter — and the fetcher replacement only stands in
// for the network.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Arsolitt/krot/internal/model"
	"github.com/Arsolitt/krot/internal/rebuild"
	"github.com/Arsolitt/krot/internal/render"
	"github.com/Arsolitt/krot/internal/sub"
	"github.com/Arsolitt/krot/internal/upstream"
	"github.com/Arsolitt/krot/internal/web"
)

// fakeUsers satisfies sub.UserSource without a database: the rebuild
// endpoints never consult it, but the sub.Server constructor requires one.
type fakeUsers struct{}

func (fakeUsers) ActiveUsers(context.Context) ([]model.User, error) { return nil, nil }

func (fakeUsers) EnabledServersWithInbounds(context.Context) ([]model.ServerInbounds, error) {
	return nil, nil
}

// fakeAuthz allows every subject; the rebuild endpoints do not check it.
type fakeAuthz struct{}

func (fakeAuthz) Allowed(context.Context, string) (bool, error) { return true, nil }

// recordingFetcher stands in for the network half of the fetcher and records
// the request it was handed, so the test can assert the relay of the client
// identification headers end to end. Fields are ordered by alignment, the
// house rule for structs here.
type recordingFetcher struct {
	req  upstream.Request
	body []byte
}

func (f *recordingFetcher) Fetch(_ context.Context, req upstream.Request) (upstream.Result, error) {
	f.req = req
	// The content type is deliberately text/html: the rebuild must classify
	// the served type from the payload, never relay a provider value that a
	// browser on the control-plane origin would act on.
	return upstream.Result{
		Status:      http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        f.body,
	}, nil
}

// rebuildSmoke serves only the default client identity relay.
func rebuildSmoke(t *testing.T, fetcher upstream.Fetcher) (http.Handler, string) {
	t.Helper()
	return rebuildSmokeWithFixed(t, fetcher, rebuild.FixedIdentity{})
}

// rebuildSmokeWithFixed assembles the real web handlers, buildRebuild closure,
// subscription handler and routing profile with an optional fixed identity.
func rebuildSmokeWithFixed(
	t *testing.T,
	fetcher upstream.Fetcher,
	fixed rebuild.FixedIdentity,
) (http.Handler, string) {
	t.Helper()

	key := []byte("0123456789abcdef0123456789abcdef")
	const baseURL = "https://vpn.example.test"
	profileJSON, err := render.HappRoutingProfileJSON("Rebuild Smoke", baseURL)
	if err != nil {
		t.Fatalf("profile json: %v", err)
	}
	logger := slog.New(slog.DiscardHandler)

	const secret = "sesame"
	subs := sub.New(key, sub.DefaultTokenNamespace, sub.Profile{
		BaseURL:             baseURL,
		Title:               "Krot VPN",
		UpdateIntervalHours: 24,
	}, fakeUsers{}, fakeAuthz{}, logger)

	pages := &web.Deps{
		BaseURL:               baseURL,
		ProfileTitle:          "Krot VPN",
		RoutingProfileJSON:    profileJSON,
		RebuildCreate:         buildRebuild(key, secret),
		RebuildSecretSet:      true,
		RebuildFixedAvailable: fixed.Configured(),
		Logger:                logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /routing.json", pages.RoutingProfile)
	mux.HandleFunc("GET /rebuild", pages.RebuildPage)
	mux.HandleFunc("POST /rebuild", pages.RebuildCreateHandler)
	rebuildHandler := subs.RebuildHandler(key, fetcher, profileJSON, fixed, logger)
	mux.Handle("GET /rbr/{token}", rebuildHandler)
	mux.Handle("GET /rbr-fixed/{token}", rebuildHandler)
	return mux, secret
}

func TestRebuildSmokePublicRoutingProfile(t *testing.T) {
	mux, _ := rebuildSmoke(t, &recordingFetcher{})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/routing.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /routing.json = %d, want 200", rec.Code)
	}
	var profile struct {
		GeoIPURL string `json:"Geoipurl"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &profile); err != nil {
		t.Fatalf("parse public routing profile: %v", err)
	}
	if want := "https://vpn.example.test/geoip.dat"; profile.GeoIPURL != want {
		t.Errorf("public Geoipurl = %q, want %q", profile.GeoIPURL, want)
	}
}

// providerJSON supplies a provider outbound for each routing target.
func providerJSON() []byte {
	return []byte(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{"port": 10808, "protocol": "socks", "tag": "socks"}],
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "blackhole", "tag": "block"},
			{"protocol": "vless", "tag": "proxy", "settings": {}}
		],
		"routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "domain": ["ext:geo:fake"], "outboundTag": "proxy"}]}
	}`)
}

func checkRebuildRoutingProfile(t *testing.T, header string, blocked []string) {
	t.Helper()
	encoded, ok := strings.CutPrefix(header, "happ://routing/onadd/")
	if !ok {
		t.Fatal("missing Happ routing/onadd deeplink in Routing header")
	}
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode routing profile: %v", err)
	}
	var profile struct {
		GeositeURL  string   `json:"Geositeurl"`
		GeoIPURL    string   `json:"Geoipurl"`
		DirectSites []string `json:"DirectSites"`
		BlockSites  []string `json:"BlockSites"`
	}
	if err := json.Unmarshal(payload, &profile); err != nil {
		t.Fatalf("parse routing profile: %v", err)
	}
	if want := "https://vpn.example.test/geoip.dat"; profile.GeoIPURL != want {
		t.Errorf("rebuilt Geoipurl = %q, want %q", profile.GeoIPURL, want)
	}
	if u, err := url.Parse(profile.GeositeURL); err != nil || u.Scheme != "https" || u.Host == "" {
		t.Errorf("Geositeurl = %q, want an HTTPS geofile URL", profile.GeositeURL)
	}
	if !slices.Contains(profile.DirectSites, "geosite:category-bank-ru") {
		t.Errorf("bank category missing from DirectSites: %v", profile.DirectSites)
	}
	if !slices.Equal(profile.BlockSites, []string{"geosite:category-ads"}) ||
		!slices.Equal(profile.BlockSites, blocked) {
		t.Errorf("want light ads in both profile and baked rules, got %v and %v", profile.BlockSites, blocked)
	}
}

// TestRebuildSmokeEndToEnd drives the whole feature over real HTTP: POST the
// provider URL to /rebuild, follow the returned link, and inspect the served
// subscription and the relayed identification headers.
func TestRebuildSmokeEndToEnd(t *testing.T) {
	fetcher := &recordingFetcher{body: providerJSON()}
	mux, secret := rebuildSmoke(t, fetcher)

	form := url.Values{
		"upstream_url": {"https://provider.example.test/sub?token=secret"},
		"proxy_tag":    {"proxy"},
		"ads_mode":     {"light"},
		"secret":       {secret},
	}
	post := httptest.NewRequest(http.MethodPost, "/rebuild", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, post)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /rebuild = %d, want 200; body: %s", postRec.Code, postRec.Body.String())
	}

	linkRe := regexp.MustCompile(`https://vpn\.example\.test/rbr/rbr_[A-Za-z0-9_-]+`)
	link := linkRe.FindString(postRec.Body.String())
	if link == "" {
		t.Fatalf("no /rbr link in the form response: %s", postRec.Body.String())
	}

	// The provider URL must not leak into the rendered page: the link is the
	// only capability.
	if strings.Contains(postRec.Body.String(), "token=secret") {
		t.Fatal("provider URL leaked into the rebuild page")
	}

	rbrPath := strings.TrimPrefix(link, "https://vpn.example.test")
	get := httptest.NewRequest(http.MethodGet, rbrPath, nil)
	get.Header.Set("User-Agent", "Happ/5.2.0")
	get.Header.Set("X-Hwid", "device-1")
	get.Header.Set("X-Ver-Os", "iOS")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200; body: %s", rbrPath, getRec.Code, getRec.Body.String())
	}

	// Identification headers must have reached the fetcher untouched.
	if got := fetcher.req.Header.Get("User-Agent"); got != "Happ/5.2.0" {
		t.Errorf("relayed User-Agent = %q, want Happ/5.2.0", got)
	}
	if got := fetcher.req.Header.Get("X-Hwid"); got != "device-1" {
		t.Errorf("relayed X-Hwid = %q, want device-1", got)
	}
	if got := fetcher.req.URL; got != "https://provider.example.test/sub?token=secret" {
		t.Errorf("fetcher URL = %q, want the sealed provider URL", got)
	}

	// The baked document must carry the krot routing rules and DNS, and must
	// keep the provider's outbounds and its proxy tag addressable.
	var baked struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
		DNS     map[string]any `json:"dns"`
		Routing struct {
			DomainStrategy string `json:"domainStrategy"`
			Rules          []struct {
				OutboundTag string   `json:"outboundTag"`
				Domain      []string `json:"domain"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &baked); err != nil {
		t.Fatalf("served body is not JSON: %v", err)
	}
	if len(baked.Outbounds) != 3 {
		t.Errorf("provider outbounds = %d, want 3 (kept verbatim)", len(baked.Outbounds))
	}
	if baked.DNS == nil {
		t.Error("baked document carries no dns block")
	}
	if baked.Routing.DomainStrategy != "IPOnDemand" {
		t.Errorf("rebuilt domain strategy = %q, want IPOnDemand", baked.Routing.DomainStrategy)
	}
	var proxyRule bool
	var blocked []string
	for _, rule := range baked.Routing.Rules {
		switch rule.OutboundTag {
		case "proxy":
			proxyRule = true
		case "block":
			blocked = append(blocked, rule.Domain...)
		}
	}
	checkRebuildRoutingProfile(t, getRec.Header().Get("Routing"), blocked)
	if !proxyRule {
		t.Errorf("no routing rule targets the provider proxy tag; rules: %+v", baked.Routing.Rules)
	}

	if ct := getRec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want the classified JSON type", ct)
	}
	if got := getRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestRebuildSmokeFixedLink checks that the two links for one token select
// distinct upstream sessions and only the relay passes client headers.
func TestRebuildSmokeFixedLink(t *testing.T) {
	fixed := rebuild.FixedIdentity{
		UserAgent: "Fixed/1.0", HWID: "fixed-hwid", DeviceOS: "Android", OSVersion: "16", DeviceModel: "fixed-model",
	}
	fetcher := &recordingFetcher{body: providerJSON()}
	mux, secret := rebuildSmokeWithFixed(t, fetcher, fixed)
	form := url.Values{
		"upstream_url": {"https://provider.example.test/sub"},
		"proxy_tag":    {"proxy"},
		"ads_mode":     {"light"},
		"secret":       {secret},
	}
	post := httptest.NewRequest(http.MethodPost, "/rebuild", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, post)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /rebuild = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	path := func(prefix string) string {
		t.Helper()
		link := regexp.MustCompile(`https://vpn\.example\.test/` + prefix + `/rbr_[A-Za-z0-9_-]+`).FindString(body)
		if link == "" {
			t.Fatalf("missing /%s link", prefix)
		}
		return strings.TrimPrefix(link, "https://vpn.example.test")
	}
	relayPath, fixedPath := path("rbr"), path("rbr-fixed")
	if strings.TrimPrefix(relayPath, "/rbr/") != strings.TrimPrefix(fixedPath, "/rbr-fixed/") {
		t.Fatal("relay and fixed links carry different tokens")
	}

	client := http.Header{
		"User-Agent":      {"Client/1.0"},
		"X-Hwid":          {"client-hwid"},
		"X-Device-Os":     {"iOS"},
		"X-Ver-Os":        {"99"},
		"X-Device-Model":  {"client-model"},
		"X-Device-Locale": {"en-US"},
	}
	get := func(target string, want http.Header) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header = client.Clone()
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", target, res.Code)
		}
		got := fetcher.req.Header
		if len(got) != len(want) {
			t.Errorf("upstream headers = %v, want %v", got, want)
		}
		for name, values := range want {
			if !slices.Equal(got[name], values) {
				t.Errorf("upstream %s = %v, want %v", name, got[name], values)
			}
		}
		return fetcher.req.SessionID
	}
	relaySession := get(relayPath, client)
	fixedSession := get(fixedPath, http.Header{
		"User-Agent":     {fixed.UserAgent},
		"X-Hwid":         {fixed.HWID},
		"X-Device-Os":    {fixed.DeviceOS},
		"X-Ver-Os":       {fixed.OSVersion},
		"X-Device-Model": {fixed.DeviceModel},
	})
	if relaySession == "" || fixedSession == "" || relaySession == fixedSession {
		t.Fatal("expected distinct, non-empty relay and fixed sessions")
	}
}

// TestRebuildSmokeFixedIdentityConfig checks that a fixed identity is optional
// but cannot be enabled with missing fields or unsafe HTTP header values.
func TestRebuildSmokeFixedIdentityConfig(t *testing.T) {
	required := []string{
		rebuildFixedHWIDEnv, rebuildFixedDeviceOSEnv, rebuildFixedOSVersionEnv, rebuildFixedDeviceModelEnv,
	}
	for _, name := range required {
		t.Setenv(name, "")
	}
	t.Setenv(rebuildFixedUserAgentEnv, "")
	if id, err := loadRebuildFixedIdentity(); err != nil || id.Configured() || id != (rebuild.FixedIdentity{}) {
		t.Fatalf("empty configuration = %+v, %v; want disabled", id, err)
	}

	t.Setenv(rebuildFixedUserAgentEnv, "Fixed/1.0")
	_, err := loadRebuildFixedIdentity()
	for _, name := range required {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("User-Agent alone: error = %v, want missing %s", err, name)
		}
	}

	t.Setenv(rebuildFixedHWIDEnv, "fixed-hwid")
	t.Setenv(rebuildFixedDeviceOSEnv, "Android")
	t.Setenv(rebuildFixedOSVersionEnv, "16")
	if _, err := loadRebuildFixedIdentity(); err == nil || !strings.Contains(err.Error(), rebuildFixedDeviceModelEnv) {
		t.Fatalf("missing model: error = %v, want missing %s", err, rebuildFixedDeviceModelEnv)
	}

	t.Setenv(rebuildFixedDeviceModelEnv, "fixed-model")
	want := rebuild.FixedIdentity{
		UserAgent: "Fixed/1.0", HWID: "fixed-hwid", DeviceOS: "Android", OSVersion: "16", DeviceModel: "fixed-model",
	}
	if id, err := loadRebuildFixedIdentity(); err != nil || !id.Configured() || id != want {
		t.Fatalf("configured identity = %+v, %v; want %+v", id, err, want)
	}
	t.Setenv(rebuildFixedUserAgentEnv, "")
	want.UserAgent = ""
	if id, err := loadRebuildFixedIdentity(); err != nil || id != want {
		t.Fatalf("without User-Agent = %+v, %v; want %+v", id, err, want)
	}
	for _, invalid := range []string{"bad\nmodel", "mødel"} {
		t.Setenv(rebuildFixedDeviceModelEnv, invalid)
		if _, err := loadRebuildFixedIdentity(); err == nil {
			t.Errorf("accepted invalid model %q", invalid)
		}
	}
}

// TestRebuildSmokeLinkList covers the other upstream shape: a base64 link
// list must come back with the routing deeplink prepended and advertised.
func TestRebuildSmokeLinkList(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.test:443?encryption=none#test"
	fetcher := &recordingFetcher{body: []byte(link + "\n")}
	mux, secret := rebuildSmoke(t, fetcher)

	form := url.Values{
		"upstream_url": {"https://provider.example.test/sub?token=secret"},
		"secret":       {secret},
	}
	post := httptest.NewRequest(http.MethodPost, "/rebuild", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, post)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /rebuild = %d, want 200", postRec.Code)
	}
	linkRe := regexp.MustCompile(`/rbr/rbr_[A-Za-z0-9_-]+`)
	rbrPath := linkRe.FindString(postRec.Body.String())
	if rbrPath == "" {
		t.Fatalf("no /rbr link in the form response: %s", postRec.Body.String())
	}

	get := httptest.NewRequest(http.MethodGet, rbrPath, nil)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200; body: %s", rbrPath, getRec.Code, getRec.Body.String())
	}
	body := getRec.Body.String()
	if !strings.Contains(body, "happ://routing/onadd/") {
		t.Errorf("link list response carries no routing deeplink: %s", body)
	}
	if !strings.Contains(body, link) {
		t.Errorf("link list response lost the provider link: %s", body)
	}
	// Header.Get canonicalizes the lookup, so the canonical spelling reads the
	// lowercase Happ header the handler set just the same.
	routingHeader := getRec.Header().Get("Routing")
	if !strings.HasPrefix(routingHeader, "happ://routing/onadd/") {
		t.Errorf("routing header = %q, want the onadd deeplink", routingHeader)
	}
	if ct := getRec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want the classified text type", ct)
	}
	if got := getRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestRebuildSmokeSecretGate covers the generator gate: a wrong secret must
// yield no token, and a tampered token must yield no fetch.
func TestRebuildSmokeSecretGate(t *testing.T) {
	fetcher := &recordingFetcher{body: providerJSON()}
	mux, _ := rebuildSmoke(t, fetcher)

	form := url.Values{
		"upstream_url": {"https://provider.example.test/sub?token=secret"},
		"secret":       {"wrong"},
	}
	post := httptest.NewRequest(http.MethodPost, "/rebuild", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, post)
	if postRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /rebuild with the wrong secret = %d, want 400", postRec.Code)
	}
	if strings.Contains(postRec.Body.String(), "/rbr/rbr_") {
		t.Fatal("wrong secret still produced a capability link")
	}

	get := httptest.NewRequest(http.MethodGet, "/rbr/rbr_deadbeef", nil)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusNotFound {
		t.Fatalf("GET tampered token = %d, want 404", getRec.Code)
	}
}

// TestRebuildSmokeTokenRoundTrip guards the seal/open pair at the wiring
// level: the closure the control plane installs must produce a token the
// handler opens, whatever the key derivation does.
func TestRebuildSmokeTokenRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	build := buildRebuild(key, "")
	token, err := build(context.Background(), nil, "https://provider.example.test/sub", "proxy", "light", "")
	if err != nil {
		t.Fatalf("buildRebuild: %v", err)
	}
	spec, err := rebuild.Open(key, token)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if spec.UpstreamURL != "https://provider.example.test/sub" || spec.ProxyTag != "proxy" || spec.AdsMode != "light" {
		t.Fatalf("spec round trip = %+v", spec)
	}
	if sid := rebuild.SessionID(key, token); len(sid) != 22 {
		t.Fatalf("session id = %q, want 22 chars", sid)
	}
}

// TestRebuildSmokeKeyDerivation covers the configuration paths of the rebuild
// key: unset derives a stable key from the token key, set is decoded as
// unpadded base64, and a malformed value is an error.
func TestRebuildSmokeKeyDerivation(t *testing.T) {
	tokenKey := []byte("0123456789abcdef0123456789abcdef")

	t.Setenv("KROT_REBUILD_KEY", "")
	derived, err := decodeRebuildKey(tokenKey)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if len(derived) != keyLen {
		t.Fatalf("derived key = %d bytes, want %d", len(derived), keyLen)
	}
	again, err := decodeRebuildKey(tokenKey)
	if err != nil || string(again) != string(derived) {
		t.Fatalf("derivation is not stable: %v", err)
	}
	if string(derived) == string(tokenKey) {
		t.Fatal("derived key equals the token key")
	}

	explicit := base64.RawStdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyz012345"))
	t.Setenv("KROT_REBUILD_KEY", explicit)
	got, err := decodeRebuildKey(tokenKey)
	if err != nil {
		t.Fatalf("explicit key: %v", err)
	}
	if string(got) != "abcdefghijklmnopqrstuvwxyz012345" {
		t.Fatalf("explicit key round trip = %q", got)
	}

	t.Setenv("KROT_REBUILD_KEY", "not-base64!!")
	if _, err := decodeRebuildKey(tokenKey); err == nil {
		t.Fatal("malformed key accepted")
	}
}

// TestRebuildSmokeSecretGateLocked exercises the build closure directly with
// the gate on: the wrong secret and no secret both fail, the right one seals.
// The comparison is over SHA-256 digests, so submissions of any length —
// empty, shorter, longer — are rejected without the secret's length ever
// mattering.
func TestRebuildSmokeSecretGateLocked(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	build := buildRebuild(key, "sesame")

	for _, wrong := range []string{"wrong", "", "sesam", "sesame ", strings.Repeat("x", 4096)} {
		if _, err := build(context.Background(), nil, "https://p.example.test/s", "", "", wrong); err == nil {
			t.Fatalf("secret %q accepted", wrong)
		}
	}
	token, err := build(context.Background(), nil, "https://p.example.test/s", "", "", "sesame")
	if err != nil {
		t.Fatalf("right secret rejected: %v", err)
	}
	if _, err := rebuild.Open(key, token); err != nil {
		t.Fatalf("sealed token does not open: %v", err)
	}
}
