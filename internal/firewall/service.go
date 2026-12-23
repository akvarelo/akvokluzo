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
	// loading marks the windows being refreshed in the background
	loading map[string]bool
	// unknown are the rule texts already seen that fit no rule
	unknown map[string]bool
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
	return &Service{store: store, ch: ch, plugin: plugin, log: log, syncNow: make(chan struct{}, 1), conns: map[string]cachedConns{}, loading: map[string]bool{}, unknown: map[string]bool{}}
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
		s.warm(ctx)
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

// newTexts reports whether a line newer than the last sync has a rule text
// that fits no rule and was not seen before. Some texts never fit (denies the
// vendor's API does not list), so each one asks for a sync only once.
func (s *Service) newTexts(unmatched []PatternHits) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, p := range unmatched {
		if p.Last.After(s.status.LastSync) && !s.unknown[p.Pattern] {
			s.unknown[p.Pattern] = true
			found = true
		}
	}
	return found
}

// Status returns the sync state.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// flowConns returns the firewall's NetFlow connections of the last span.
// The query takes seconds, so an answer is reused: up to connsTTL as it is,
// then up to connsStale while a new one is fetched in the background.
func (s *Service) flowConns(ctx context.Context, exporter string, span time.Duration) ([]Conn, error) {
	key := exporter + "|" + span.String()
	s.mu.Lock()
	c, ok := s.conns[key]
	age := time.Since(c.at)
	if !ok || age >= connsStale(span) {
		s.mu.Unlock()
		return s.loadConns(ctx, key, exporter, span)
	}
	if age >= connsTTL && !s.loading[key] {
		s.loading[key] = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if _, err := s.loadConns(ctx, key, exporter, span); err != nil {
				s.log.Warn("netflow refresh", "window", span, "error", err)
			}
			s.mu.Lock()
			delete(s.loading, key)
			s.mu.Unlock()
		}()
	}
	s.mu.Unlock()
	return c.conns, nil
}

// loadConns asks ClickHouse and fills the cache.
func (s *Service) loadConns(ctx context.Context, key, exporter string, span time.Duration) ([]Conn, error) {
	to := time.Now().UTC()
	conns, err := s.ch.FlowConns(ctx, to.Add(-span), to, exporter, MaxConns)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.conns {
		if time.Since(c.at) >= maxStale {
			delete(s.conns, k) // up to MaxConns entries each
		}
	}
	s.conns[key] = cachedConns{at: time.Now(), conns: conns}
	return conns, nil
}

// warm loads the window the rules page opens with, so the page does not
// wait for it.
func (s *Service) warm(ctx context.Context) {
	cfg, err := s.store.Config(ctx)
	if err != nil {
		return
	}
	if exp := s.exporter(cfg); exp != "" {
		if _, err := s.flowConns(ctx, exp, defaultWindow); err != nil {
			s.log.Warn("netflow", "error", err)
		}
	}
}

const (
	connsTTL = time.Minute
	maxStale = time.Hour
	// defaultWindow is the window the rules page opens with.
	defaultWindow = 24 * time.Hour
)

// connsStale is how old an answer may be: a twentieth of its window (3 min
// for 1 h), at most maxStale.
func connsStale(span time.Duration) time.Duration {
	return max(connsTTL, min(span/20, maxStale))
}

// MaxConns caps the connections replayed per request; the busiest come
// first, so the cap cuts the long tail.
const MaxConns = 200000
