package firewall

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An answer that is a little old comes back at once and is renewed in the
// background; one that is too old is not used.
func TestFlowConnsCache(t *testing.T) {
	var queries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { queries.Add(1) }))
	defer srv.Close()
	s := NewService(nil, NewCH(strings.TrimPrefix(srv.URL, "http://"), "flows"), nil, slog.Default())
	get := func() {
		t.Helper()
		if _, err := s.flowConns(context.Background(), "fw01", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	age := func(d time.Duration) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for k, c := range s.conns {
			c.at = time.Now().Add(-d)
			s.conns[k] = c
		}
	}
	get()
	get()
	if n := queries.Load(); n != 1 {
		t.Fatalf("%d queries for two calls, want 1", n)
	}
	age(2 * time.Minute)
	get()
	for i := 0; i < 100 && queries.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := queries.Load(); n != 2 {
		t.Fatalf("%d queries, want a refresh in the background", n)
	}
	for i := 0; i < 100; i++ { // until the refresh is stored
		s.mu.Lock()
		busy := len(s.loading) > 0
		s.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	age(10 * time.Minute)
	get()
	if n := queries.Load(); n != 3 {
		t.Fatalf("%d queries, want a fresh answer for an old one", n)
	}
}
