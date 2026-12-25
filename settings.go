package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxSavedLocations  = 200
	maxLocationNameLen = 64
)

var errLocationNotFound = errors.New("地址不存在")

// targetState mirrors the persisted wloc_settings object. Nil pointers mean
// "no target saved" (passthrough mode, matching wloc.js).
// utcPlus8 is used for the updatedAt timestamp so it matches the +08:00
// suffix produced by wloc-settings.js regardless of the host timezone.
var utcPlus8 = time.FixedZone("UTC+8", 8*60*60)

type savedLocation struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Longitude    float64 `json:"longitude"`
	Latitude     float64 `json:"latitude"`
	Accuracy     int     `json:"accuracy"`
	RandomRadius float64 `json:"randomRadius"`
	CreatedAt    string  `json:"createdAt,omitempty"`
}

type targetState struct {
	Longitude      *float64        `json:"longitude"`
	Latitude       *float64        `json:"latitude"`
	Accuracy       int             `json:"accuracy"`
	RandomRadius   float64         `json:"randomRadius"`
	UpdatedAt      string          `json:"updatedAt,omitempty"`
	SavedLocations []savedLocation `json:"savedLocations,omitempty"`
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
	var loaded targetState
	if len(st.SavedLocations) > 0 {
		locs := make([]savedLocation, 0, len(st.SavedLocations))
		for _, loc := range st.SavedLocations {
			if len(locs) >= maxSavedLocations {
				break
			}
			loc.ID = strings.TrimSpace(loc.ID)
			loc.Name = strings.TrimSpace(loc.Name)
			if loc.ID == "" || loc.Name == "" {
				continue
			}
			if utf8.RuneCountInString(loc.Name) > maxLocationNameLen {
				runes := []rune(loc.Name)
				loc.Name = string(runes[:maxLocationNameLen])
			}
			if math.IsNaN(loc.Latitude) || math.IsNaN(loc.Longitude) ||
				math.IsInf(loc.Latitude, 0) || math.IsInf(loc.Longitude, 0) ||
				loc.Latitude < -90 || loc.Latitude > 90 || loc.Longitude < -180 || loc.Longitude > 180 {
				continue
			}
			if loc.Accuracy <= 0 {
				loc.Accuracy = 25
			}
			if loc.RandomRadius < 0 || math.IsNaN(loc.RandomRadius) || math.IsInf(loc.RandomRadius, 0) {
				loc.RandomRadius = 0
			}
			locs = append(locs, loc)
		}
		if len(locs) > 0 {
			loaded.SavedLocations = locs
		}
	}
	hasValidTarget := st.Latitude != nil && st.Longitude != nil &&
		!math.IsNaN(*st.Latitude) && !math.IsNaN(*st.Longitude) &&
		!math.IsInf(*st.Latitude, 0) && !math.IsInf(*st.Longitude, 0) &&
		*st.Latitude >= -90 && *st.Latitude <= 90 && *st.Longitude >= -180 && *st.Longitude <= 180
	if hasValidTarget {
		loaded.Longitude = st.Longitude
		loaded.Latitude = st.Latitude
		loaded.Accuracy = st.Accuracy
		if loaded.Accuracy <= 0 {
			loaded.Accuracy = 25
		}
		loaded.RandomRadius = st.RandomRadius
		if loaded.RandomRadius < 0 || math.IsNaN(loaded.RandomRadius) || math.IsInf(loaded.RandomRadius, 0) {
			loaded.RandomRadius = 0
		}
		loaded.UpdatedAt = st.UpdatedAt
	}
	s.state = loaded
	if hasValidTarget {
		s.logf("[RELOC] 已加载坐标: lon=%.6f lat=%.6f acc=%d radius=%.1f", *loaded.Longitude, *loaded.Latitude, loaded.Accuracy, loaded.RandomRadius)
	}
	if len(loaded.SavedLocations) > 0 {
		s.logf("[RELOC] 已加载常用地址: %d 个", len(loaded.SavedLocations))
	}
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
	if len(st.SavedLocations) > 0 {
		st.SavedLocations = append([]savedLocation(nil), st.SavedLocations...)
	} else {
		st.SavedLocations = nil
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
	s.state = targetState{SavedLocations: s.state.SavedLocations}
	return s.persistLocked()
}

func (s *stateStore) copyLocationsLocked() []savedLocation {
	out := make([]savedLocation, len(s.state.SavedLocations))
	copy(out, s.state.SavedLocations)
	return out
}

func (s *stateStore) ListLocations() []savedLocation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.copyLocationsLocked()
}

func (s *stateStore) AddLocation(name string, lon, lat float64, acc int, radius float64) (savedLocation, []savedLocation, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return savedLocation{}, nil, errors.New("请输入地址名称")
	}
	if utf8.RuneCountInString(name) > maxLocationNameLen {
		return savedLocation{}, nil, errors.New("地址名称不能超过 64 个字符")
	}
	if math.IsNaN(lon) || math.IsNaN(lat) || math.IsInf(lon, 0) || math.IsInf(lat, 0) {
		return savedLocation{}, nil, errors.New("坐标无效")
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return savedLocation{}, nil, errors.New("坐标超出范围")
	}
	if acc <= 0 {
		acc = 25
	}
	if math.IsNaN(radius) || math.IsInf(radius, 0) || radius < 0 {
		radius = 0
	}
	var rawID [8]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return savedLocation{}, nil, err
	}
	loc := savedLocation{
		ID:           hex.EncodeToString(rawID[:]),
		Name:         name,
		Longitude:    lon,
		Latitude:     lat,
		Accuracy:     acc,
		RandomRadius: radius,
		CreatedAt:    time.Now().In(utcPlus8).Format("2006-01-02T15:04:05.000-07:00"),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.SavedLocations) >= maxSavedLocations {
		return savedLocation{}, nil, errors.New("常用地址数量已达上限")
	}
	prev := s.state.SavedLocations
	next := make([]savedLocation, 0, len(prev)+1)
	next = append(next, loc)
	next = append(next, prev...)
	s.state.SavedLocations = next
	if err := s.persistLocked(); err != nil {
		s.state.SavedLocations = prev
		return savedLocation{}, nil, err
	}
	s.logf("[RELOC] 已收藏常用地址: %s (lon=%.6f lat=%.6f acc=%d radius=%.1f)", loc.Name, loc.Longitude, loc.Latitude, loc.Accuracy, loc.RandomRadius)
	return loc, s.copyLocationsLocked(), nil
}

func (s *stateStore) DeleteLocation(id string) ([]savedLocation, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("缺少 id 参数")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, loc := range s.state.SavedLocations {
		if loc.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errLocationNotFound
	}
	prev := s.state.SavedLocations
	next := make([]savedLocation, 0, len(prev)-1)
	next = append(next, prev[:idx]...)
	next = append(next, prev[idx+1:]...)
	s.state.SavedLocations = next
	if err := s.persistLocked(); err != nil {
		s.state.SavedLocations = prev
		return nil, err
	}
	return s.copyLocationsLocked(), nil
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

func addLocationsHeaders(h http.Header) {
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, X-Reloc-Token, Content-Type, *")
	h.Set("Cache-Control", "no-store")
}

func (s *server) handleLocationsHTTP(w http.ResponseWriter, r *http.Request) {
	addLocationsHeaders(w.Header())
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if s.auth.Enabled() && !s.auth.isAuthenticated(r) {
		s.auth.writeUnauthorizedJSON(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSONResponse(w, r, http.StatusOK, map[string]any{
			"success":   true,
			"locations": s.store.ListLocations(),
		})
	case http.MethodPost:
		var raw []byte
		if r.Body != nil {
			var err error
			raw, err = io.ReadAll(io.LimitReader(r.Body, 16384))
			if err != nil {
				writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{"success": false, "error": "读取请求体失败"})
				return
			}
		}
		var reqBody struct {
			Name         string   `json:"name"`
			Longitude    *float64 `json:"longitude"`
			Lon          *float64 `json:"lon"`
			Latitude     *float64 `json:"latitude"`
			Lat          *float64 `json:"lat"`
			Accuracy     *float64 `json:"accuracy"`
			Acc          *float64 `json:"acc"`
			RandomRadius *float64 `json:"randomRadius"`
		}
		if err := json.Unmarshal(raw, &reqBody); err != nil {
			writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{"success": false, "error": "请求 JSON 无效"})
			return
		}
		lonPtr := reqBody.Longitude
		if lonPtr == nil {
			lonPtr = reqBody.Lon
		}
		latPtr := reqBody.Latitude
		if latPtr == nil {
			latPtr = reqBody.Lat
		}
		if lonPtr == nil || latPtr == nil {
			writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{"success": false, "error": "缺少经纬度参数"})
			return
		}
		acc := 25
		accPtr := reqBody.Accuracy
		if accPtr == nil {
			accPtr = reqBody.Acc
		}
		if accPtr != nil && !math.IsNaN(*accPtr) && !math.IsInf(*accPtr, 0) && *accPtr > 0 {
			acc = int(math.Round(*accPtr))
			if acc <= 0 {
				acc = 25
			}
		}
		radius := 0.0
		if reqBody.RandomRadius != nil {
			radius = *reqBody.RandomRadius
		}
		loc, list, err := s.store.AddLocation(reqBody.Name, *lonPtr, *latPtr, acc, radius)
		if err != nil {
			writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		writeJSONResponse(w, r, http.StatusOK, map[string]any{
			"success":   true,
			"location":  loc,
			"locations": list,
		})
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" && r.Body != nil {
			if raw, err := io.ReadAll(io.LimitReader(r.Body, 4096)); err == nil && len(raw) > 0 {
				var delBody struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(raw, &delBody) == nil {
					id = strings.TrimSpace(delBody.ID)
				}
			}
		}
		if id == "" {
			writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{"success": false, "error": "缺少 id 参数"})
			return
		}
		list, err := s.store.DeleteLocation(id)
		if err != nil {
			if errors.Is(err, errLocationNotFound) {
				writeJSONResponse(w, r, http.StatusNotFound, map[string]any{"success": false, "error": err.Error()})
				return
			}
			writeJSONResponse(w, r, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return
		}
		writeJSONResponse(w, r, http.StatusOK, map[string]any{
			"success":   true,
			"locations": list,
		})
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, DELETE, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
