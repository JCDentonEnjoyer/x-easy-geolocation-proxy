package stats

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxLogEntries  = 500
	maxLogHostLen  = 255
	maxLogPathLen  = 256
	maxLogFieldLen = 128
)

// LogEntry represents a single processed HTTP or HTTPS connection/request.
type LogEntry struct {
	ID          uint64 `json:"id"`
	Timestamp   string `json:"timestamp"`
	Protocol    string `json:"protocol"` // "HTTP" or "HTTPS"
	Port        int    `json:"port"`
	ClientIP    string `json:"client_ip"`
	CountryCode string `json:"country_code"`
	Host        string `json:"host"` // HTTP Host or TLS SNI
	Path        string `json:"path,omitempty"`
	Action      string `json:"action"` // "allowed", "blocked", "bypass_acme"
	Reason      string `json:"reason"`
	MatchedHost string `json:"matched_host,omitempty"`
}

// CountryStat holds request counts for a country.
type CountryStat struct {
	Code    string `json:"code"`
	Allowed uint64 `json:"allowed"`
	Blocked uint64 `json:"blocked"`
}

// Summary holds aggregate counters for the dashboard.
type Summary struct {
	StartedAt         string        `json:"started_at"`
	MaxLogEntries     int           `json:"max_log_entries"`
	TotalAllowed      uint64        `json:"total_allowed"`
	TotalBlocked      uint64        `json:"total_blocked"`
	TotalACMEBypassed uint64        `json:"total_acme_bypassed"`
	ActiveConnections int64         `json:"active_connections"`
	TopBlocked        []CountryStat `json:"top_blocked"`
	TopAllowed        []CountryStat `json:"top_allowed"`
}

// Store records metrics and a bounded ring buffer of recent events.
type Store struct {
	startedAt         time.Time
	totalAllowed      atomic.Uint64
	totalBlocked      atomic.Uint64
	totalACMEBypassed atomic.Uint64
	activeConns       atomic.Int64
	nextID            atomic.Uint64

	mu             sync.RWMutex
	entries        []LogEntry
	head           int
	count          int
	countryAllowed map[string]uint64
	countryBlocked map[string]uint64
}

// NewStore creates a new metrics store.
func NewStore() *Store {
	return &Store{
		startedAt:      time.Now().UTC(),
		entries:        make([]LogEntry, MaxLogEntries),
		countryAllowed: make(map[string]uint64),
		countryBlocked: make(map[string]uint64),
	}
}

func (s *Store) IncActive() { s.activeConns.Add(1) }
func (s *Store) DecActive() { s.activeConns.Add(-1) }

// sanitizeLogField strips ASCII control characters and bounds field length so untrusted
// external Host/Path inputs cannot bloat RAM, inject control chars, or freeze the Web UI.
func sanitizeLogField(s string, maxLen int) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	limit := len(s)
	truncated := false
	if limit > maxLen {
		limit = maxLen
		truncated = true
	}
	b.Grow(limit + 3)
	for i := 0; i < limit; i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}

// Record logs an event and updates counters.
func (s *Store) Record(e LogEntry) {
	e.ID = s.nextID.Add(1)
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.ClientIP = sanitizeLogField(e.ClientIP, 64)
	e.CountryCode = sanitizeLogField(e.CountryCode, 8)
	e.Host = sanitizeLogField(e.Host, maxLogHostLen)
	e.Path = sanitizeLogField(e.Path, maxLogPathLen)
	e.Reason = sanitizeLogField(e.Reason, 64)
	e.MatchedHost = sanitizeLogField(e.MatchedHost, maxLogFieldLen)

	switch e.Action {
	case "bypass_acme":
		s.totalACMEBypassed.Add(1)
	case "blocked":
		s.totalBlocked.Add(1)
	default:
		s.totalAllowed.Add(1)
	}

	cc := e.CountryCode
	if cc == "" {
		cc = "--"
	}

	s.mu.Lock()
	s.entries[s.head] = e
	s.head = (s.head + 1) % MaxLogEntries
	if s.count < MaxLogEntries {
		s.count++
	}
	if e.Action == "blocked" {
		s.countryBlocked[cc]++
	} else {
		s.countryAllowed[cc]++
	}
	s.mu.Unlock()
}

// Summary returns aggregate statistics and top country rankings.
func (s *Store) Summary() Summary {
	s.mu.RLock()
	blocked := make([]CountryStat, 0, len(s.countryBlocked))
	for code, cnt := range s.countryBlocked {
		blocked = append(blocked, CountryStat{Code: code, Blocked: cnt, Allowed: s.countryAllowed[code]})
	}
	allowed := make([]CountryStat, 0, len(s.countryAllowed))
	for code, cnt := range s.countryAllowed {
		allowed = append(allowed, CountryStat{Code: code, Allowed: cnt, Blocked: s.countryBlocked[code]})
	}
	s.mu.RUnlock()

	sort.Slice(blocked, func(i, j int) bool { return blocked[i].Blocked > blocked[j].Blocked })
	if len(blocked) > 8 {
		blocked = blocked[:8]
	}

	sort.Slice(allowed, func(i, j int) bool { return allowed[i].Allowed > allowed[j].Allowed })
	if len(allowed) > 8 {
		allowed = allowed[:8]
	}

	return Summary{
		StartedAt:         s.startedAt.Format(time.RFC3339),
		MaxLogEntries:     MaxLogEntries,
		TotalAllowed:      s.totalAllowed.Load(),
		TotalBlocked:      s.totalBlocked.Load(),
		TotalACMEBypassed: s.totalACMEBypassed.Load(),
		ActiveConnections: s.activeConns.Load(),
		TopBlocked:        blocked,
		TopAllowed:        allowed,
	}
}

// Logs returns recent log entries newest-first, optionally filtered by action ("allowed", "blocked", "bypass_acme").
func (s *Store) Logs(actionFilter string, limit int) []LogEntry {
	if limit <= 0 || limit > MaxLogEntries {
		limit = 200
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]LogEntry, 0, min(s.count, limit))
	for i := 0; i < s.count && len(res) < limit; i++ {
		idx := (s.head - 1 - i + MaxLogEntries) % MaxLogEntries
		entry := s.entries[idx]
		if actionFilter != "" && actionFilter != "all" && entry.Action != actionFilter {
			continue
		}
		res = append(res, entry)
	}
	return res
}

// Reset clears counters and logs.
func (s *Store) Reset() {
	s.totalAllowed.Store(0)
	s.totalBlocked.Store(0)
	s.totalACMEBypassed.Store(0)

	s.mu.Lock()
	s.head = 0
	s.count = 0
	s.countryAllowed = make(map[string]uint64)
	s.countryBlocked = make(map[string]uint64)
	s.mu.Unlock()
}
