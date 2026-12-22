package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// namesHandler answers address -> device name, taken from Akvarelo's
// device list (GET <base>/api/devices) and kept for five minutes. Without
// a base URL, or when Akvarelo does not answer, the map is empty.
func namesHandler(base string, log *slog.Logger) http.HandlerFunc {
	var (
		mu    sync.Mutex
		names = map[string]string{}
		at    time.Time
	)
	client := &http.Client{Timeout: 10 * time.Second}
	fetch := func(ctx context.Context) (map[string]string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/api/devices", nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		var list []struct {
			Addr  string `json:"addr"`
			Shown string `json:"shown"`
		}
		if err := json.NewDecoder(res.Body).Decode(&list); err != nil {
			return nil, err
		}
		m := make(map[string]string, len(list))
		for _, d := range list {
			if d.Shown != "" {
				m[d.Addr] = d.Shown
			}
		}
		return m, nil
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if base == "" {
			writeJSON(w, map[string]string{})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > 5*time.Minute {
			if m, err := fetch(r.Context()); err != nil {
				log.Warn("device names", "from", base, "error", err)
			} else {
				names = m
			}
			at = time.Now()
		}
		writeJSON(w, names)
	}
}
