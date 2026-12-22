package firewall

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Store keeps the firewall service's settings and the rule set history in
// SQLite. The API key lives here and nowhere else.
type Store struct {
	db *sql.DB
}

const storeSchema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rulesets (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	firewall TEXT NOT NULL,
	fetched TEXT NOT NULL,
	hash TEXT NOT NULL,
	body TEXT NOT NULL
);`

// OpenStore opens or creates the database.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(storeSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("firewall store %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Config is what the user set up.
type Config struct {
	APIKey   string   `json:"api_key,omitempty"`
	Firewall Firewall `json:"firewall"`
	// Exporter is the NetFlow exporter name (Akvorado ExporterName) of the
	// firewall, for replaying its flows through the rules.
	Exporter string `json:"exporter"`
}

// Config reads the settings; a missing entry is the zero value.
func (s *Store) Config(ctx context.Context) (Config, error) {
	var c Config
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'config'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(raw), &c)
}

// PutConfig stores the settings.
func (s *Store) PutConfig(ctx context.Context, c Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES ('config', ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, string(b))
	return err
}

// Save stores a rule set when it differs from the latest one of the same
// firewall and reports whether it did.
func (s *Store) Save(ctx context.Context, rs RuleSet) (bool, error) {
	var last string
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM rulesets WHERE firewall = ? ORDER BY id DESC LIMIT 1`, rs.Firewall).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if last == rs.Hash {
		return false, nil
	}
	b, err := json.Marshal(rs)
	if err != nil {
		return false, err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO rulesets (firewall, fetched, hash, body) VALUES (?, ?, ?, ?)`,
		rs.Firewall, rs.Fetched.UTC().Format(time.RFC3339), rs.Hash, string(b))
	return err == nil, err
}

// Version is one entry of the rule set history.
type Version struct {
	ID      int64     `json:"id"`
	Fetched time.Time `json:"fetched"` // first seen
	Hash    string    `json:"hash"`
	Rules   int       `json:"rules"`
}

// History lists the stored rule sets of a firewall, newest first.
func (s *Store) History(ctx context.Context, firewall string) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, fetched, hash, json_array_length(body, '$.rules') FROM rulesets WHERE firewall = ? ORDER BY id DESC`, firewall)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Version{}
	for rows.Next() {
		var v Version
		var at string
		if err := rows.Scan(&v.ID, &at, &v.Hash, &v.Rules); err != nil {
			return nil, err
		}
		v.Fetched, _ = time.Parse(time.RFC3339, at)
		out = append(out, v)
	}
	return out, rows.Err()
}

// RuleSet returns a stored rule set; id 0 is the latest one of the firewall.
func (s *Store) RuleSet(ctx context.Context, firewall string, id int64) (RuleSet, bool, error) {
	var body string
	var err error
	if id == 0 {
		err = s.db.QueryRowContext(ctx, `SELECT body FROM rulesets WHERE firewall = ? ORDER BY id DESC LIMIT 1`, firewall).Scan(&body)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT body FROM rulesets WHERE firewall = ? AND id = ?`, firewall, id).Scan(&body)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return RuleSet{}, false, nil
	}
	if err != nil {
		return RuleSet{}, false, err
	}
	var rs RuleSet
	return rs, true, json.Unmarshal([]byte(body), &rs)
}
