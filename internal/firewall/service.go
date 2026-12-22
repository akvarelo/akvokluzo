package firewall

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Service syncs the rules of the configured firewall and answers the API.
type Service struct {
	store  *Store
	ch     *CH
	plugin Plugin
	log    *slog.Logger

	mu       sync.Mutex
	status   Status
	syncNow  chan struct{}
	lastPoke time.Time
	// syncing is held for one sync, so the button and the loop take turns
	syncing sync.Mutex
	// conns caches flowConns by exporter and window
	conns map[string]cachedConns
}

// Status is the state of the rule sync.
type Status struct {
	LastSync   time.Time `json:"last_sync,omitzero"`
	LastChange time.Time `json:"last_change,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	Syncing    bool      `json:"syncing"`
}

type cachedConns struct {
	at    time.Time
	conns []Conn
}

// exporter is the NetFlow exporter to replay, "" without NetFlow.
func (s *Service) exporter(cfg Config) string {
	if !s.ch.NetFlow() {
		return ""
	}
	return cfg.Exporter
}

// NewService wires the parts together.
func NewService(store *Store, ch *CH, plugin Plugin, log *slog.Logger) *Service {
	return &Service{store: store, ch: ch, plugin: plugin, log: log, syncNow: make(chan struct{}, 1), conns: map[string]cachedConns{}}
}

// Run creates fw_events and syncs the rules every interval, or sooner when
// asked, until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	go func() {
		// ClickHouse may start after us.
		for {
			err := s.ch.EnsureTable(ctx)
			if err == nil {
				return
			}
			s.log.Warn("fw_events not created yet", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
	}()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Sync(ctx); err != nil && !errors.Is(err, errNotConfigured) {
			s.log.Warn("rule sync", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.syncNow:
		}
	}
}

var errNotConfigured = errors.New("no firewall configured yet")

// Sync fetches the rules once and stores them when they changed.
func (s *Service) Sync(ctx context.Context) error {
	s.syncing.Lock()
	defer s.syncing.Unlock()
	cfg, err := s.store.Config(ctx)
	if err != nil {
		return err
	}
	if cfg.APIKey == "" || cfg.Firewall.ID == "" {
		return errNotConfigured
	}
	s.mu.Lock()
	s.status.Syncing = true
	s.mu.Unlock()
	rs, err := s.plugin.Rules(ctx, Settings{APIKey: cfg.APIKey}, cfg.Firewall)
	changed := false
	if err == nil {
		changed, err = s.store.Save(ctx, rs)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status.Syncing = false
	s.status.LastSync = time.Now().UTC()
	if err != nil {
		s.status.LastError = err.Error()
		return err
	}
	s.status.LastError = ""
	if changed {
		s.status.LastChange = s.status.LastSync
		s.log.Info("rule set changed", "firewall", rs.Firewall, "rules", len(rs.Rules), "hash", rs.Hash)
	}
	return nil
}

// RequestSync asks the loop for a sync soon; calls within five minutes of
// the last one are dropped, so unknown log lines do not hammer the API.
func (s *Service) RequestSync(force bool) {
	s.mu.Lock()
	if !force && time.Since(s.lastPoke) < 5*time.Minute {
		s.mu.Unlock()
		return
	}
	s.lastPoke = time.Now()
	s.mu.Unlock()
	select {
	case s.syncNow <- struct{}{}:
	default:
	}
}

// Status returns the sync state.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// flowConns returns the firewall's NetFlow connections of a window, cached
// for connsTTL: the rules view and what-ifs ask for the same window often.
func (s *Service) flowConns(ctx context.Context, exporter string, from, to time.Time, span time.Duration) ([]Conn, error) {
	key := exporter + "|" + span.String()
	s.mu.Lock()
	c, ok := s.conns[key]
	s.mu.Unlock()
	if ok && time.Since(c.at) < connsTTL {
		return c.conns, nil
	}
	conns, err := s.ch.FlowConns(ctx, from, to, exporter, MaxConns)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	for k, c := range s.conns {
		if time.Since(c.at) >= connsTTL {
			delete(s.conns, k) // up to MaxConns entries each
		}
	}
	s.conns[key] = cachedConns{at: time.Now(), conns: conns}
	s.mu.Unlock()
	return conns, nil
}

// connsTTL is how long the connections of a window are reused.
const connsTTL = time.Minute

// MaxConns caps the connections replayed per request; the busiest come
// first, so the cap cuts the long tail.
const MaxConns = 200000
