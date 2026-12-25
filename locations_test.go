package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateStoreSavedLocationsPersistenceAndClear(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "reloc-state.json")
	store := newStateStore(statePath, t.Logf)

	if got := store.ListLocations(); got == nil || len(got) != 0 {
		t.Fatalf("initial ListLocations() = %#v, want empty non-nil slice", got)
	}

	// Add two locations (including negative coordinates and custom accuracy/radius).
	loc1, list1, err := store.AddLocation("公司", 113.94114, 22.544577, 15, 0)
	if err != nil {
		t.Fatalf("AddLocation 1: %v", err)
	}
	if len(list1) != 1 || list1[0].ID != loc1.ID || loc1.CreatedAt == "" {
		t.Fatalf("unexpected AddLocation 1 result: loc=%+v list=%+v", loc1, list1)
	}

	loc2, list2, err := store.AddLocation("伦敦", -0.127765, 51.507446, 30, 50)
	if err != nil {
		t.Fatalf("AddLocation 2: %v", err)
	}
	if len(list2) != 2 || list2[0].ID != loc2.ID || list2[1].ID != loc1.ID {
		t.Fatalf("newest location should be first: list=%+v", list2)
	}

	// Reload from disk and verify order and values are preserved.
	reloaded := newStateStore(statePath, t.Logf)
	got := reloaded.ListLocations()
	if len(got) != 2 || got[0].Name != "伦敦" || got[1].Name != "公司" {
		t.Fatalf("reloaded locations = %+v", got)
	}
	if got[0].Longitude != -0.127765 || got[0].Latitude != 51.507446 || got[0].Accuracy != 30 || got[0].RandomRadius != 50 {
		t.Fatalf("reloaded loc2 mismatch: %+v", got[0])
	}

	// Save an active target, then Clear(): active target must be cleared while savedLocations stay intact.
	if err := reloaded.Save(113.94114, 22.544577, 25, floatPtr(10)); err != nil {
		t.Fatalf("Save active target: %v", err)
	}
	if err := reloaded.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, ok := reloaded.Target(); ok {
		t.Fatalf("expected active target to be cleared")
	}
	if len(reloaded.ListLocations()) != 2 {
		t.Fatalf("Clear() unexpectedly dropped saved locations: %+v", reloaded.ListLocations())
	}

	// Reload state file containing ONLY savedLocations (no active latitude/longitude).
	reloaded2 := newStateStore(statePath, t.Logf)
	if _, ok := reloaded2.Target(); ok {
		t.Fatalf("expected passthrough mode when active coords are nil")
	}
	if len(reloaded2.ListLocations()) != 2 || reloaded2.ListLocations()[0].ID != loc2.ID {
		t.Fatalf("reloaded2 locations after clear = %+v", reloaded2.ListLocations())
	}

	// Verify validation errors.
	if _, _, err := reloaded2.AddLocation("   ", 0, 0, 25, 0); err == nil {
		t.Fatalf("expected error for empty name")
	}
	if _, _, err := reloaded2.AddLocation(strings.Repeat("家", maxLocationNameLen+1), 0, 0, 25, 0); err == nil {
		t.Fatalf("expected error for overlong name")
	}
	if _, _, err := reloaded2.AddLocation("越界", 181, 0, 25, 0); err == nil {
		t.Fatalf("expected error for out-of-range longitude")
	}
	if _, _, err := reloaded2.AddLocation("越界", 0, -91, 25, 0); err == nil {
		t.Fatalf("expected error for out-of-range latitude")
	}
	if _, err := reloaded2.DeleteLocation("missing-id"); !errors.Is(err, errLocationNotFound) {
		t.Fatalf("DeleteLocation(missing) err = %v, want errLocationNotFound", err)
	}

	// Verify 0,0 coordinates are valid.
	zeroLoc, _, err := reloaded2.AddLocation("原点", 0, 0, 20, 0)
	if err != nil {
		t.Fatalf("AddLocation(0,0) failed: %v", err)
	}
	if _, err := reloaded2.DeleteLocation(zeroLoc.ID); err != nil {
		t.Fatalf("DeleteLocation(zeroLoc): %v", err)
	}

	// Verify maxSavedLocations cap.
	capPath := filepath.Join(t.TempDir(), "cap-state.json")
	capStore := newStateStore(capPath, t.Logf)
	for i := 0; i < maxSavedLocations; i++ {
		if _, _, err := capStore.AddLocation("点", 10, 20, 25, 0); err != nil {
			t.Fatalf("AddLocation %d failed: %v", i, err)
		}
	}
	if _, _, err := capStore.AddLocation("超出上限", 10, 20, 25, 0); err == nil {
		t.Fatalf("expected error when exceeding maxSavedLocations")
	}
}

func TestLocationsLoadSanitizesDirtyEntriesWithoutActiveTarget(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "dirty-state.json")
	raw := `{
  "longitude": null,
  "latitude": null,
  "savedLocations": [
    {"id": "", "name": "无ID", "longitude": 10, "latitude": 20},
    {"id": "bad1", "name": "   ", "longitude": 10, "latitude": 20},
    {"id": "bad2", "name": "越界", "longitude": 200, "latitude": 20},
    {"id": "ok1", "name": "有效", "longitude": 113.5, "latitude": 22.5, "accuracy": 0, "randomRadius": -5}
  ]
}`
	if err := os.WriteFile(statePath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write dirty state: %v", err)
	}
	st := newStateStore(statePath, t.Logf)
	if _, ok := st.Target(); ok {
		t.Fatalf("expected no active target")
	}
	locs := st.ListLocations()
	if len(locs) != 1 || locs[0].ID != "ok1" || locs[0].Accuracy != 25 || locs[0].RandomRadius != 0 {
		t.Fatalf("sanitized locations = %+v", locs)
	}
}

func TestLocationsHTTPEndpoints(t *testing.T) {
	env := newTestEnv(t, false)
	ts := httptest.NewServer(env.server.uiHandler())
	defer ts.Close()

	// OPTIONS preflight.
	optReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/reloc-locations", nil)
	resp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatalf("OPTIONS /reloc-locations: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("OPTIONS = %d ACAO=%q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}

	// GET initially returns empty JSON array (not null).
	resp, err = http.Get(ts.URL + "/reloc-locations")
	if err != nil {
		t.Fatalf("GET /reloc-locations: %v", err)
	}
	var initBody struct {
		Success   bool            `json:"success"`
		Locations json.RawMessage `json:"locations"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&initBody); err != nil {
		resp.Body.Close()
		t.Fatalf("decode initial GET: %v", err)
	}
	resp.Body.Close()
	if !initBody.Success || string(initBody.Locations) != "[]" {
		t.Fatalf("initial GET = success:%v locations:%s, want []", initBody.Success, string(initBody.Locations))
	}

	// POST invalid bodies return 400.
	for _, body := range []string{
		`{bad`,
		`{"name":"","latitude":22.5,"longitude":113.9}`,
		`{"name":"缺坐标"}`,
		`{"name":"越界","latitude":99,"longitude":113.9}`,
	} {
		resp, err = http.Post(ts.URL+"/reloc-locations", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST invalid %q: %v", body, err)
		}
		d := decodeJSONBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest || d["success"] != false {
			t.Fatalf("POST invalid %q = %d %v, want 400", body, resp.StatusCode, d)
		}
	}

	// POST valid body with (0,0) coordinates succeeds.
	resp, err = http.Post(ts.URL+"/reloc-locations", "application/json",
		strings.NewReader(`{"name":"赤道零点","latitude":0,"longitude":0,"accuracy":12,"randomRadius":5}`))
	if err != nil {
		t.Fatalf("POST valid (0,0): %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("POST valid = %d %v", resp.StatusCode, d)
	}
	locMap := d["location"].(map[string]any)
	id := locMap["id"].(string)
	if id == "" || locMap["name"] != "赤道零点" || locMap["latitude"] != float64(0) || locMap["longitude"] != float64(0) {
		t.Fatalf("unexpected created location: %v", locMap)
	}

	// DELETE missing id returns 400.
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/reloc-locations", nil)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE missing id: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DELETE missing id = %d, want 400", resp.StatusCode)
	}

	// DELETE unknown id returns 404.
	delReq, _ = http.NewRequest(http.MethodDelete, ts.URL+"/reloc-locations?id=nope", nil)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE unknown id: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE unknown id = %d, want 404", resp.StatusCode)
	}

	// DELETE existing id succeeds.
	delReq, _ = http.NewRequest(http.MethodDelete, ts.URL+"/reloc-locations?id="+id, nil)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE existing id: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true || len(d["locations"].([]any)) != 0 {
		t.Fatalf("DELETE existing id = %d %v", resp.StatusCode, d)
	}

	// Unsupported method returns 405.
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/reloc-locations", nil)
	resp, err = http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /reloc-locations: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT = %d, want 405", resp.StatusCode)
	}
}

func TestLocationsAuthAndProxyPlainHTTP(t *testing.T) {
	const secret = "loc-secret"
	env := newAuthedTestEnv(t, secret)
	ts := httptest.NewServer(env.server.uiHandler())
	defer ts.Close()

	// Unauthenticated requests on UI port return 401.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		req, _ := http.NewRequest(method, ts.URL+"/reloc-locations", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("unauth %s UI: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s UI = %d, want 401", method, resp.StatusCode)
		}
	}

	// Bearer & X-Reloc-Token work on UI port.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/reloc-locations",
		strings.NewReader(`{"name":"Bearer点","lat":22.5,"lon":113.9,"acc":20,"randomRadius":0}`))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Bearer POST: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("Bearer POST = %d %v", resp.StatusCode, d)
	}
	createdID := d["location"].(map[string]any)["id"].(string)

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/reloc-locations", nil)
	req.Header.Set("X-Reloc-Token", secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("X-Reloc-Token GET: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || len(d["locations"].([]any)) != 1 {
		t.Fatalf("X-Reloc-Token GET = %d %v", resp.StatusCode, d)
	}

	// Proxy plain HTTP (http://reloc.setup/reloc-locations) enforces auth and persists.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := noRedirectClient(t, jar, env.proxyAddr)

	resp, err = client.Get("http://reloc.setup/reloc-locations")
	if err != nil {
		t.Fatalf("unauth proxy GET /reloc-locations: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth proxy GET = %d, want 401", resp.StatusCode)
	}

	resp, err = client.Post("http://reloc.setup/login", "application/json", strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatalf("proxy login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy login = %d", resp.StatusCode)
	}

	resp, err = client.Post("http://reloc.setup/reloc-locations", "application/json",
		strings.NewReader(`{"name":"代理收藏","latitude":31.2304,"longitude":121.4737,"accuracy":15}`))
	if err != nil {
		t.Fatalf("proxy POST /reloc-locations: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || len(d["locations"].([]any)) != 2 {
		t.Fatalf("proxy POST = %d %v", resp.StatusCode, d)
	}
	proxyID := d["location"].(map[string]any)["id"].(string)

	delReq, _ := http.NewRequest(http.MethodDelete, "http://reloc.setup/reloc-locations?id="+proxyID, nil)
	resp, err = client.Do(delReq)
	if err != nil {
		t.Fatalf("proxy DELETE /reloc-locations: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || len(d["locations"].([]any)) != 1 {
		t.Fatalf("proxy DELETE = %d %v", resp.StatusCode, d)
	}

	// Clean up first item via UI Bearer DELETE.
	delReq, _ = http.NewRequest(http.MethodDelete, ts.URL+"/reloc-locations?id="+createdID, nil)
	delReq.Header.Set("Authorization", "Bearer "+secret)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("Bearer DELETE: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(env.store.ListLocations()) != 0 {
		t.Fatalf("Bearer DELETE = %d remaining=%d", resp.StatusCode, len(env.store.ListLocations()))
	}
}
