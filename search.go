package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	defaultAmapEndpoint = "https://restapi.amap.com/v3/place/text"
	defaultOSMEndpoint  = "https://nominatim.openstreetmap.org/search"
	maxSearchBodyBytes  = 1 << 20
)

type searchResult struct {
	Name      string  `json:"name"`
	Address   string  `json:"address"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Source    string  `json:"source"`
}

// amapString handles Amap REST fields that return [] instead of "" when empty.
type amapString string

func (s *amapString) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = amapString(str)
		return nil
	}
	*s = ""
	return nil
}

func formatAmapAddress(pname, cityname, adname, addr string) string {
	parts := make([]string, 0, 4)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		for _, existing := range parts {
			if existing == v {
				return
			}
		}
		parts = append(parts, v)
	}
	add(pname)
	add(cityname)
	add(adname)
	add(addr)
	return strings.Join(parts, "")
}

func amapErrorMessage(infoCode, info string) string {
	switch strings.TrimSpace(infoCode) {
	case "10009":
		return "高德 Key 平台类型不匹配，请在控制台使用「Web服务」类型的 Key"
	case "10001":
		return "高德 Key 无效，请检查 -amap-key 或 RELOC_AMAP_KEY"
	case "10003", "10004":
		return "高德搜索配额已超限，请稍后再试"
	default:
		info = strings.TrimSpace(info)
		if info == "" {
			info = "未知错误"
		}
		return "高德搜索失败: " + info
	}
}

func (s *server) searchAmap(ctx context.Context, query string) ([]searchResult, error) {
	u, err := url.Parse(s.amapEndpoint)
	if err != nil {
		return nil, fmt.Errorf("高德搜索地址无效: %w", err)
	}
	q := u.Query()
	q.Set("key", s.cfg.amapKey)
	q.Set("keywords", query)
	q.Set("offset", "8")
	q.Set("page", "1")
	q.Set("extensions", "base")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.searchClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求高德搜索失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSearchBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("读取高德搜索响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("高德搜索返回 HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Status   amapString `json:"status"`
		Info     amapString `json:"info"`
		InfoCode amapString `json:"infocode"`
		POIs     []struct {
			Name     amapString `json:"name"`
			Location amapString `json:"location"`
			PName    amapString `json:"pname"`
			CityName amapString `json:"cityname"`
			AdName   amapString `json:"adname"`
			Address  amapString `json:"address"`
		} `json:"pois"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析高德搜索响应失败: %w", err)
	}
	if string(parsed.Status) != "1" {
		return nil, fmt.Errorf("%s", amapErrorMessage(string(parsed.InfoCode), string(parsed.Info)))
	}

	results := make([]searchResult, 0, len(parsed.POIs))
	for _, poi := range parsed.POIs {
		locParts := strings.Split(strings.TrimSpace(string(poi.Location)), ",")
		if len(locParts) != 2 {
			continue
		}
		gcjLon, err1 := strconv.ParseFloat(strings.TrimSpace(locParts[0]), 64)
		gcjLat, err2 := strconv.ParseFloat(strings.TrimSpace(locParts[1]), 64)
		if err1 != nil || err2 != nil || math.IsNaN(gcjLat) || math.IsNaN(gcjLon) || math.IsInf(gcjLat, 0) || math.IsInf(gcjLon, 0) {
			continue
		}
		wgsLat, wgsLon := gcj02ToWGS84(gcjLat, gcjLon)
		name := strings.TrimSpace(string(poi.Name))
		addr := formatAmapAddress(string(poi.PName), string(poi.CityName), string(poi.AdName), string(poi.Address))
		if name == "" {
			name = addr
		}
		results = append(results, searchResult{
			Name:      name,
			Address:   addr,
			Latitude:  round8(wgsLat),
			Longitude: round8(wgsLon),
			Source:    "amap",
		})
	}
	return results, nil
}

func (s *server) searchNominatim(ctx context.Context, query string) ([]searchResult, error) {
	u, err := url.Parse(s.osmEndpoint)
	if err != nil {
		return nil, fmt.Errorf("OSM 搜索地址无效: %w", err)
	}
	q := u.Query()
	q.Set("format", "json")
	q.Set("limit", "6")
	q.Set("accept-language", "zh-CN,zh")
	q.Set("q", query)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Reloc-Revived/1.0 (+https://github.com/pythonzm/Reloc2)")
	resp, err := s.searchClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OSM 搜索失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSearchBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("读取 OSM 搜索响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSM 搜索返回 HTTP %d", resp.StatusCode)
	}

	var parsed []struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		Lat         string `json:"lat"`
		Lon         string `json:"lon"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析 OSM 搜索响应失败: %w", err)
	}

	results := make([]searchResult, 0, len(parsed))
	for _, p := range parsed {
		lat, err1 := strconv.ParseFloat(strings.TrimSpace(p.Lat), 64)
		lon, err2 := strconv.ParseFloat(strings.TrimSpace(p.Lon), 64)
		if err1 != nil || err2 != nil || math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
			continue
		}
		display := strings.TrimSpace(p.DisplayName)
		name := strings.TrimSpace(p.Name)
		if name == "" && display != "" {
			if idx := strings.IndexAny(display, ",，"); idx > 0 {
				name = strings.TrimSpace(display[:idx])
			} else {
				name = display
			}
		}
		results = append(results, searchResult{
			Name:      name,
			Address:   display,
			Latitude:  round8(lat),
			Longitude: round8(lon),
			Source:    "osm",
		})
	}
	return results, nil
}

func addSearchHeaders(h http.Header) {
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, X-Reloc-Token, Content-Type, *")
	h.Set("Cache-Control", "no-store")
}

func (s *server) handleSearchHTTP(w http.ResponseWriter, r *http.Request) {
	addSearchHeaders(w.Header())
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

	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query == "" {
		writeJSONResponse(w, r, http.StatusBadRequest, map[string]any{
			"success": false,
			"error":   "请输入搜索关键词",
		})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider == "" {
		provider = "auto"
	}

	ctx := r.Context()
	if s.cfg.amapKey != "" && provider != "osm" {
		results, err := s.searchAmap(ctx, query)
		if err != nil {
			writeJSONResponse(w, r, http.StatusBadGateway, map[string]any{
				"success":  false,
				"provider": "amap",
				"error":    err.Error(),
			})
			return
		}
		if len(results) > 0 || provider == "amap" {
			writeJSONResponse(w, r, http.StatusOK, map[string]any{
				"success":  true,
				"provider": "amap",
				"results":  results,
			})
			return
		}
	}

	results, err := s.searchNominatim(ctx, query)
	if err != nil {
		writeJSONResponse(w, r, http.StatusBadGateway, map[string]any{
			"success":  false,
			"provider": "osm",
			"error":    err.Error(),
		})
		return
	}
	writeJSONResponse(w, r, http.StatusOK, map[string]any{
		"success":  true,
		"provider": "osm",
		"results":  results,
	})
}
