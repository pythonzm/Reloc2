package main

import (
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoordConversion(t *testing.T) {
	china := []struct {
		name     string
		lat, lon float64
	}{
		{"shenzhen", 22.544577, 113.941140},
		{"beijing", 39.9042, 116.4074},
		{"shanghai", 31.2304, 121.4737},
	}
	for _, c := range china {
		gLat, gLon := wgs84ToGCJ02(c.lat, c.lon)
		dist := haversineMeters(c.lat, c.lon, gLat, gLon)
		if dist < 100 || dist > 800 {
			t.Fatalf("%s offset = %.1fm, want between 100m and 800m", c.name, dist)
		}
		wLat, wLon := gcj02ToWGS84(gLat, gLon)
		if math.Abs(wLat-c.lat) > 1e-7 || math.Abs(wLon-c.lon) > 1e-7 {
			t.Fatalf("%s roundtrip = (%.9f, %.9f), want (%.9f, %.9f)", c.name, wLat, wLon, c.lat, c.lon)
		}
	}

	overseas := []struct {
		name     string
		lat, lon float64
	}{
		{"london", 51.507446, -0.127765},
		{"newyork", 40.7128, -74.0060},
	}
	for _, c := range overseas {
		gLat, gLon := wgs84ToGCJ02(c.lat, c.lon)
		if gLat != c.lat || gLon != c.lon {
			t.Fatalf("%s wgs84ToGCJ02 changed overseas coord: (%f,%f)", c.name, gLat, gLon)
		}
		wLat, wLon := gcj02ToWGS84(c.lat, c.lon)
		if wLat != c.lat || wLon != c.lon {
			t.Fatalf("%s gcj02ToWGS84 changed overseas coord: (%f,%f)", c.name, wLat, wLon)
		}
	}
}

func newSearchTestServer(t *testing.T, token, amapKey string, amapHandler, osmHandler http.HandlerFunc) (*server, *httptest.Server) {
	t.Helper()
	var amapURL, osmURL string
	if amapHandler != nil {
		as := httptest.NewServer(amapHandler)
		t.Cleanup(as.Close)
		amapURL = as.URL
	}
	if osmHandler != nil {
		osrv := httptest.NewServer(osmHandler)
		t.Cleanup(osrv.Close)
		osmURL = osrv.URL
	}
	store := newStateStore(filepath.Join(t.TempDir(), "state.json"), t.Logf)
	srv, err := newServer(serverConfig{
		control:      true,
		uiToken:      token,
		amapKey:      amapKey,
		amapEndpoint: amapURL,
		osmEndpoint:  osmURL,
		logger:       discardLogger(),
	}, store)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.lanIP = "192.168.50.10"
	ui := httptest.NewServer(srv.uiHandler())
	t.Cleanup(ui.Close)
	return srv, ui
}

func TestSearchEndpoints(t *testing.T) {
	var amapCalls, osmCalls int
	amapOK := func(w http.ResponseWriter, r *http.Request) {
		amapCalls++
		if r.URL.Query().Get("key") != "test-amap-key" {
			t.Fatalf("missing amap key query param")
		}
		q := r.URL.Query().Get("keywords")
		w.Header().Set("Content-Type", "application/json")
		if q == "London" {
			_, _ = w.Write([]byte(`{"status":"1","info":"OK","infocode":"10000","pois":[]}`))
			return
		}
		// Include Beijing (deduplicated pname/cityname) and empty "address": [].
		_, _ = w.Write([]byte(`{
			"status":"1",
			"info":"OK",
			"infocode":"10000",
			"pois":[
				{
					"name":"天安门",
					"location":"116.403414,39.908823",
					"pname":"北京市",
					"cityname":"北京市",
					"adname":"东城区",
					"address":"东长安街"
				},
				{
					"name":"空地址点",
					"location":"113.946240,22.541850",
					"pname":"广东省",
					"cityname":"深圳市",
					"adname":"南山区",
					"address":[]
				}
			]
		}`))
	}
	osmOK := func(w http.ResponseWriter, r *http.Request) {
		osmCalls++
		if r.Header.Get("User-Agent") == "" {
			t.Fatalf("missing User-Agent header for Nominatim")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"name":"London","display_name":"London, Greater London, England, United Kingdom","lat":"51.507446","lon":"-0.127765"}
		]`))
	}

	_, ui := newSearchTestServer(t, "", "test-amap-key", amapOK, osmOK)

	// Missing q returns 400.
	resp, err := http.Get(ui.URL + "/reloc-search")
	if err != nil {
		t.Fatalf("GET empty search: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty search status = %d, want 400", resp.StatusCode)
	}

	// Amap success, GCJ-02 -> WGS-84 conversion, empty address [] handling, city dedupe.
	resp, err = http.Get(ui.URL + "/reloc-search?q=%E5%A4%A9%E5%AE%89%E9%97%A8")
	if err != nil {
		t.Fatalf("GET amap search: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true || d["provider"] != "amap" {
		t.Fatalf("amap search = %d %v", resp.StatusCode, d)
	}
	results := d["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("amap results len = %d, want 2", len(results))
	}
	r0 := results[0].(map[string]any)
	wantLat, wantLon := gcj02ToWGS84(39.908823, 116.403414)
	if math.Abs(r0["latitude"].(float64)-wantLat) > 1e-7 || math.Abs(r0["longitude"].(float64)-wantLon) > 1e-7 {
		t.Fatalf("converted coord = (%v,%v), want (%.8f,%.8f)", r0["latitude"], r0["longitude"], wantLat, wantLon)
	}
	if r0["address"] != "北京市东城区东长安街" {
		t.Fatalf("deduped address = %q, want 北京市东城区东长安街", r0["address"])
	}
	r1 := results[1].(map[string]any)
	if r1["address"] != "广东省深圳市南山区" || r1["source"] != "amap" {
		t.Fatalf("empty address [] handling = %v", r1)
	}

	// Empty Amap results fall back to Nominatim.
	resp, err = http.Get(ui.URL + "/reloc-search?q=London")
	if err != nil {
		t.Fatalf("GET fallback search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["provider"] != "osm" || len(d["results"].([]any)) != 1 {
		t.Fatalf("fallback search = %d %v", resp.StatusCode, d)
	}
	if amapCalls != 2 || osmCalls != 1 {
		t.Fatalf("calls amap=%d osm=%d, want 2,1", amapCalls, osmCalls)
	}

	// provider=osm forces Nominatim.
	resp, err = http.Get(ui.URL + "/reloc-search?provider=osm&q=London")
	if err != nil {
		t.Fatalf("GET forced osm search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["provider"] != "osm" {
		t.Fatalf("forced osm = %d %v", resp.StatusCode, d)
	}
	if amapCalls != 2 || osmCalls != 2 {
		t.Fatalf("after forced osm calls amap=%d osm=%d, want 2,2", amapCalls, osmCalls)
	}

	// Amap key platform mismatch (10009) returns 502 with provider=amap and helpful Chinese message.
	_, badUI := newSearchTestServer(t, "", "bad-js-key", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"0","info":"USERKEY_PLAT_NOMATCH","infocode":"10009"}`))
	}, osmOK)
	resp, err = http.Get(badUI.URL + "/reloc-search?q=北京")
	if err != nil {
		t.Fatalf("GET bad key search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusBadGateway || d["provider"] != "amap" || !strings.Contains(d["error"].(string), "Web服务") {
		t.Fatalf("bad key search = %d %v", resp.StatusCode, d)
	}

	// OSM upstream failure returns 502 with provider=osm so frontend can fall back to direct fetch.
	_, badOSMUI := newSearchTestServer(t, "", "", nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	resp, err = http.Get(badOSMUI.URL + "/reloc-search?provider=osm&q=London")
	if err != nil {
		t.Fatalf("GET bad osm search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusBadGateway || d["provider"] != "osm" {
		t.Fatalf("bad osm search = %d %v", resp.StatusCode, d)
	}

	// Without amapKey, goes straight to Nominatim.
	_, noKeyUI := newSearchTestServer(t, "", "", nil, osmOK)
	resp, err = http.Get(noKeyUI.URL + "/reloc-search?q=London")
	if err != nil {
		t.Fatalf("GET no-key search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["provider"] != "osm" {
		t.Fatalf("no-key search = %d %v", resp.StatusCode, d)
	}
}

func TestSearchAuthAndProxyPlainHTTP(t *testing.T) {
	const secret = "search-secret"
	srv, ui := newSearchTestServer(t, secret, "", nil, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"Tokyo","display_name":"Tokyo, Japan","lat":"35.6762","lon":"139.6503"}]`))
	})
	proxyAddr := startProxyServer(t, srv)

	// UI port unauthenticated -> 401.
	resp, err := http.Get(ui.URL + "/reloc-search?q=Tokyo")
	if err != nil {
		t.Fatalf("unauth UI search: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth UI search = %d, want 401", resp.StatusCode)
	}

	// Header token -> 200.
	req, _ := http.NewRequest(http.MethodGet, ui.URL+"/reloc-search?q=Tokyo", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Bearer UI search: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["provider"] != "osm" {
		t.Fatalf("Bearer UI search = %d %v", resp.StatusCode, d)
	}

	// Proxy plain HTTP enforces auth.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := noRedirectClient(t, jar, proxyAddr)
	resp, err = client.Get("http://reloc.setup/reloc-search?q=Tokyo")
	if err != nil {
		t.Fatalf("unauth proxy search: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth proxy search = %d, want 401", resp.StatusCode)
	}

	resp, err = client.Post("http://reloc.setup/login", "application/json", strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatalf("proxy login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy login = %d", resp.StatusCode)
	}

	resp, err = client.Get("http://reloc.setup/reloc-search?q=Tokyo")
	if err != nil {
		t.Fatalf("authed proxy search: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || len(d["results"].([]any)) != 1 {
		t.Fatalf("authed proxy search = %d %v", resp.StatusCode, d)
	}
}
