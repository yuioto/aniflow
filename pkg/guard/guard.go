package guard

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// Option configures an Engine.
type Option func(*engineConfig)

type engineConfig struct {
	rules          []Rule
	dryRun         bool
	allowlist      []netip.Prefix
	ledgerCapacity int
	ledgerTTL      time.Duration
	onBan          func(BanEvent)
	clock          func() time.Time
}

// WithBuiltinRules appends BuiltinRules() to the engine.
func WithBuiltinRules() Option {
	return func(c *engineConfig) {
		c.rules = append(c.rules, BuiltinRules()...)
	}
}

// WithRule appends a single Rule to the engine.
func WithRule(r Rule) Option {
	return func(c *engineConfig) {
		if r != nil {
			c.rules = append(c.rules, r)
		}
	}
}

// WithRules appends multiple Rules to the engine.
func WithRules(rules ...Rule) Option {
	return func(c *engineConfig) {
		for _, r := range rules {
			if r != nil {
				c.rules = append(c.rules, r)
			}
		}
	}
}

// WithDryRun puts the engine in shadow mode: rules are evaluated and OnBan is
// called with DryRun=true, but Blocklist is not mutated and no connections are marked banned.
func WithDryRun(dryRun bool) Option {
	return func(c *engineConfig) { c.dryRun = dryRun }
}

// WithAllowlist sets custom allowlist prefixes (replaces DefaultAllowlist).
func WithAllowlist(prefixes ...netip.Prefix) Option {
	return func(c *engineConfig) { c.allowlist = append([]netip.Prefix(nil), prefixes...) }
}

// WithLedgerCapacity sets the maximum number of (IP, InfoHash) pairs tracked in memory.
func WithLedgerCapacity(n int) Option {
	return func(c *engineConfig) { c.ledgerCapacity = n }
}

// WithLedgerTTL sets how long idle peer ledger entries are retained.
func WithLedgerTTL(d time.Duration) Option {
	return func(c *engineConfig) { c.ledgerTTL = d }
}

// WithOnBan registers a callback invoked when a new ban is applied (or simulated in DryRun).
func WithOnBan(fn func(BanEvent)) Option {
	return func(c *engineConfig) { c.onBan = fn }
}

// WithClock overrides the time source (useful for deterministic tests).
func WithClock(fn func() time.Time) Option {
	return func(c *engineConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

// Engine coordinates peer ledger tracking, rule evaluation, and IP/CIDR blocklisting.
type Engine struct {
	blocklist *Blocklist
	ledger    *Ledger
	clock     func() time.Time

	mu     sync.RWMutex
	rules  []Rule
	dryRun bool
	onBan  func(BanEvent)
}

// New constructs a new anti-leech Engine.
func New(opts ...Option) *Engine {
	cfg := engineConfig{
		clock: time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Engine{
		blocklist: NewBlocklist(cfg.allowlist...),
		ledger:    NewLedger(cfg.ledgerCapacity, cfg.ledgerTTL),
		clock:     cfg.clock,
		rules:     cfg.rules,
		dryRun:    cfg.dryRun,
		onBan:     cfg.onBan,
	}
}

// Blocklist returns the underlying thread-safe Blocklist for connection-layer filtering.
func (e *Engine) Blocklist() *Blocklist { return e.blocklist }

// SetRules atomically replaces the active rule slice (e.g. on config/script reload).
func (e *Engine) SetRules(rules ...Rule) {
	cleaned := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r != nil {
			cleaned = append(cleaned, r)
		}
	}
	e.mu.Lock()
	e.rules = cleaned
	e.mu.Unlock()
}

// SetDryRun toggles shadow mode at runtime.
func (e *Engine) SetDryRun(dryRun bool) {
	e.mu.Lock()
	e.dryRun = dryRun
	e.mu.Unlock()
}

// ImportBans loads unexpired bans into the dynamic blocklist.
func (e *Engine) ImportBans(records []BanRecord) int {
	return e.blocklist.ImportBans(records, e.clock())
}

// ActiveBans returns all non-expired dynamic bans.
func (e *Engine) ActiveBans() []BanRecord {
	return e.blocklist.ActiveBans(e.clock())
}

// Sweep removes expired dynamic bans and stale ledger entries.
func (e *Engine) Sweep() (bansRemoved, ledgerRemoved int) {
	now := e.clock()
	return e.blocklist.Sweep(now), e.ledger.Sweep(now)
}

// Inspect updates the cross-reconnect ledger with samples, evaluates all rules,
// updates the dynamic blocklist, and returns connections that should be closed.
func (e *Engine) Inspect(ctx context.Context, samples []PeerSample) InspectResult {
	now := e.clock()
	views := e.ledger.Update(samples, now)

	e.mu.RLock()
	rules := append([]Rule(nil), e.rules...)
	dryRun := e.dryRun
	onBan := e.onBan
	e.mu.RUnlock()

	res := InspectResult{
		Views:         views,
		BannedConnIDs: make(map[uint64]BanEvent),
	}

	// Collect and deduplicate actions by normalized prefix (longest TTL wins).
	dedup := make(map[netip.Prefix]Action)
	for _, r := range rules {
		if ctx.Err() != nil {
			break
		}
		for _, act := range r.Evaluate(ctx, views) {
			if !act.Target.IsValid() {
				continue
			}
			target := normalizePrefix(act.Target)
			act.Target = target
			if prev, ok := dedup[target]; !ok || act.TTL > prev.TTL {
				dedup[target] = act
			}
		}
	}

	// Apply bans (or emit dry-run events).
	for target, act := range dedup {
		if e.blocklist.IsAllowed(target.Addr()) {
			continue
		}
		rec := BanRecord{
			Prefix:   target,
			Rule:     act.Rule,
			Reason:   act.Reason,
			BannedAt: now,
		}
		if act.TTL > 0 {
			rec.ExpiresAt = now.Add(act.TTL)
		}

		ev := BanEvent{
			Record: rec,
			Peer:   act.Peer,
			DryRun: dryRun,
		}

		if dryRun {
			res.Events = append(res.Events, ev)
			if onBan != nil {
				onBan(ev)
			}
			continue
		}

		if e.blocklist.Ban(rec) {
			res.Events = append(res.Events, ev)
			if onBan != nil {
				onBan(ev)
			}
		}
	}

	if dryRun {
		return res
	}

	// Identify every active peer connection whose IP is now blocked (new or existing).
	for _, v := range views {
		if rec, blocked := e.blocklist.LookupAt(v.Addr, now); blocked {
			res.BannedConnIDs[v.ConnID] = BanEvent{
				Record: rec,
				Peer:   v,
				DryRun: false,
			}
		}
	}
	return res
}
