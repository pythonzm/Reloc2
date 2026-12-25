package main

import (
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// targetState mirrors the persisted wloc_settings object. Nil pointers mean
// "no target saved" (passthrough mode, matching wloc.js).
// utcPlus8 is used for the updatedAt timestamp so it matches the +08:00
// suffix produced by wloc-settings.js regardless of the host timezone.
var utcPlus8 = time.FixedZone("UTC+8", 8*60*60)

type targetState struct {
	Longitude    *float64 `json:"longitude"`
	Latitude     *float64 `json:"latitude"`
	Accuracy     int      `json:"accuracy"`
	RandomRadius float64  `json:"randomRadius"`
	UpdatedAt    string   `json:"updatedAt,omitempty"`
}

type stateStore struct {
	mu    sync.RWMutex
	path  string
	state targetState
	logf  func(format string, args ...any)
}

func newStateStore(path string, logf func(string, ...any)) *stateStore {
	s := &stateStore{path: path, logf: logf}
	if s.logf == nil {
		s.logf = log.Printf
	}
	s.load()
	return s
}

func (s *stateStore) load() {
	if s.path == "" {
		return
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logf("[RELOC] 读取状态文件 %s 失败: %v", s.path, err)
		}
		return
	}
	var st targetState
	if err := json.Unmarshal(data, &st); err != nil {
		s.logf("[RELOC] 解析状态文件 %s 失败: %v", s.path, err)
		return
	}
	if st.Latitude == nil || st.Longitude == nil ||
		math.IsNaN(*st.Latitude) || math.IsNaN(*st.Longitude) ||
		*st.Latitude < -90 || *st.Latitude > 90 || *st.Longitude < -180 || *st.Longitude > 180 {
		return
	}
	if st.Accuracy <= 0 {
		st.Accuracy = 25
	}
	if st.RandomRadius < 0 || math.IsNaN(st.RandomRadius) || math.IsInf(st.RandomRadius, 0) {
		st.RandomRadius = 0
	}
	s.state = st
	s.logf("[RELOC] 已加载坐标: lon=%.6f lat=%.6f acc=%d radius=%.1f", *st.Longitude, *st.Latitude, st.Accuracy, st.RandomRadius)
}

// Target returns the stored target, or ok=false in passthrough mode.
func (s *stateStore) Target() (target, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.Latitude == nil || s.state.Longitude == nil {
		return target{}, false
	}
	return target{
		Latitude:     *s.state.Latitude,
		Longitude:    *s.state.Longitude,
		Accuracy:     s.state.Accuracy,
		RandomRadius: s.state.RandomRadius,
	}, true
}

func (s *stateStore) Snapshot() targetState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.state
	if st.Longitude != nil {
		v := *st.Longitude
		st.Longitude = &v
	}
	if st.Latitude != nil {
		v := *st.Latitude
		st.Latitude = &v
	}
	return st
}

func (s *stateStore) Save(lon, lat float64, acc int, radius *float64) error {
	if math.IsNaN(lon) || math.IsNaN(lat) || math.IsInf(lon, 0) || math.IsInf(lat, 0) {
		return errors.New("坐标无效")
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return errors.New("坐标超出范围")
	}
	if acc <= 0 {
		acc = 25
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lonCopy, latCopy := lon, lat
	s.state.Longitude = &lonCopy
	s.state.Latitude = &latCopy
	s.state.Accuracy = acc
	if radius != nil {
		r := *radius
		if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 {
			r = 0
		}
		s.state.RandomRadius = r
	}
	if math.IsNaN(s.state.RandomRadius) || s.state.RandomRadius < 0 {
		s.state.RandomRadius = 0
	}
	// wloc-settings.js writes new Date(Date.now() + 8h).toISOString()
	// with "Z" replaced by "+08:00"; keep the exact same format.
	s.state.UpdatedAt = time.Now().In(utcPlus8).Format("2006-01-02T15:04:05.000-07:00")
	return s.persistLocked()
}

func (s *stateStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = targetState{}
	return s.persistLocked()
}

func (s *stateStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".reloc-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func parseQueryFloat(v string) (float64, bool) {
	v = strings.TrimSpace(strings.ReplaceAll(v, ",", "."))
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// settingsJSON implements the same GET API as wloc's wloc-settings.js:
//
//	?lon=&lat=&acc=&randomRadius=   save (default)
//	?action=query                   query
//	?action=clear                   clear
func (s *stateStore) settingsJSON(r *http.Request) ([]byte, string) {
	q := r.URL.Query()
	action := q.Get("action")
	if action == "" {
		action = "save"
	}
	respond := func(m map[string]any) []byte {
		b, _ := json.Marshal(m)
		return b
	}
	switch action {
	case "query":
		st := s.Snapshot()
		if st.Latitude == nil || st.Longitude == nil {
			return respond(map[string]any{"success": false, "error": "无已保存的坐标"}), ""
		}
		m := map[string]any{
			"success":      true,
			"longitude":    *st.Longitude,
			"latitude":     *st.Latitude,
			"accuracy":     st.Accuracy,
			"randomRadius": st.RandomRadius,
		}
		if st.UpdatedAt != "" {
			m["updatedAt"] = st.UpdatedAt
		}
		return respond(m), ""
	case "clear":
		if err := s.Clear(); err != nil {
			s.logf("[RELOC] 清除坐标失败: %v", err)
			return respond(map[string]any{"success": false, "error": "清除失败: " + err.Error()}), ""
		}
		s.logf("[RELOC] 已清除坐标，恢复真实定位（透传模式）")
		return respond(map[string]any{"success": true}), ""
	default:
		lonStr := q.Get("lon")
		if lonStr == "" {
			lonStr = q.Get("longitude")
		}
		latStr := q.Get("lat")
		if latStr == "" {
			latStr = q.Get("latitude")
		}
		lon, okLon := parseQueryFloat(lonStr)
		lat, okLat := parseQueryFloat(latStr)
		if !okLon || !okLat || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
			return respond(map[string]any{"success": false, "error": "缺少 lon/lat 参数"}), ""
		}
		accStr := q.Get("acc")
		if accStr == "" {
			accStr = q.Get("accuracy")
		}
		acc := 25
		if accStr != "" {
			if v, ok := parseQueryFloat(accStr); ok && v > 0 {
				acc = int(v)
				if acc <= 0 {
					acc = 25
				}
			}
		}
		var radius *float64
		if rStr := q.Get("randomRadius"); rStr != "" {
			if v, ok := parseQueryFloat(rStr); ok && v >= 0 {
				radius = &v
			}
		}
		if err := s.Save(lon, lat, acc, radius); err != nil {
			return respond(map[string]any{"success": false, "error": err.Error()}), ""
		}
		st := s.Snapshot()
		s.logf("[RELOC] 已保存目标坐标: lon=%.6f lat=%.6f acc=%d radius=%.1f", lon, lat, acc, st.RandomRadius)
		return respond(map[string]any{
			"success":      true,
			"longitude":    lon,
			"latitude":     lat,
			"accuracy":     acc,
			"randomRadius": st.RandomRadius,
		}), ""
	}
}

func addSettingsHeaders(h http.Header) {
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, X-Reloc-Token, Content-Type, *")
	h.Set("Cache-Control", "no-store")
}

func (s *server) settingsResponse(req *http.Request) *http.Response {
	return serveHTTPToResponse(req, http.HandlerFunc(s.handleSettingsHTTP))
}

func (s *server) handleSettingsHTTP(w http.ResponseWriter, r *http.Request) {
	addSettingsHeaders(w.Header())
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.auth.Enabled() && !s.auth.isAuthenticated(r) {
		s.auth.writeUnauthorizedJSON(w, r)
		return
	}
	body, _ := s.store.settingsJSON(r)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}
