package guard

import (
	"context"
	"net/netip"
	"time"
)

// ActionKind specifies how a offending peer should be sanctioned.
type ActionKind uint8

const (
	ActionBanIP ActionKind = iota + 1
	ActionBanSubnet
)

func (k ActionKind) String() string {
	switch k {
	case ActionBanIP:
		return "ban_ip"
	case ActionBanSubnet:
		return "ban_subnet"
	default:
		return "unknown"
	}
}

// PeerSample is a single point-in-time observation of an active peer connection
// supplied by a BitTorrent client.
type PeerSample struct {
	// ConnID uniquely identifies a live peer connection instance so the ledger
	// computes per-connection byte deltas accurately across inspect ticks.
	ConnID uint64

	InfoHash string
	Addr     netip.Addr

	PeerID     string
	ClientName string

	Progress    float64 // [0.0, 1.0]
	IsSeed      bool
	Uploaded    int64 // cumulative bytes uploaded over this ConnID
	Downloaded  int64 // cumulative bytes downloaded over this ConnID
	UploadSpeed int64 // optional bytes/sec; if <= 0, estimated from tick deltas

	TorrentSize int64
	PieceLength int64
	ConnectedAt time.Time
}

// PeerView is the enriched peer snapshot evaluated by rules (including cross-reconnect
// history and per-subnet multi-dialing statistics).
type PeerView struct {
	ConnID      uint64
	InfoHash    string
	Addr        netip.Addr
	IP          string
	Subnet      string
	PeerID      string
	ClientName  string
	Progress    float64
	IsSeed      bool
	TorrentSize int64
	PieceLength int64

	ConnAge           time.Duration
	UploadedSession   int64
	DownloadedSession int64
	UploadSpeed       int64

	UploadedTotalToIP          int64
	DownloadedTotalFromIP      int64
	MaxProgress                float64
	ProgressRegressed          bool
	ReconnectCount             int
	SameSubnetPeers            int
	SameSubnetLowProgressPeers int
}

// Action is a declarative sanction returned by a Rule.
type Action struct {
	Kind   ActionKind
	Target netip.Prefix
	TTL    time.Duration
	Rule   string
	Reason string
	Peer   PeerView
}

// Rule evaluates a batch of live peers and returns declarative ban actions.
type Rule interface {
	Name() string
	Evaluate(ctx context.Context, peers []PeerView) []Action
}

// BanRecord represents an active or persisted IP/CIDR ban entry.
type BanRecord struct {
	Prefix    netip.Prefix
	Rule      string
	Reason    string
	BannedAt  time.Time
	ExpiresAt time.Time // zero means no expiry (static/permanent)
}

// IsExpired reports whether the ban has expired as of now.
func (r BanRecord) IsExpired(now time.Time) bool {
	return !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)
}

// BanEvent is emitted via Engine's OnBan callback whenever a new ban is applied
// (or simulated in DryRun mode).
type BanEvent struct {
	Record BanRecord
	Peer   PeerView
	DryRun bool
}

// InspectResult summarizes a single Engine.Inspect pass.
type InspectResult struct {
	Views         []PeerView
	BannedConnIDs map[uint64]BanEvent
	Events        []BanEvent
}

// DefaultSubnetPrefix returns the default aggregation prefix for an address:
// /24 for IPv4 and /64 for IPv6.
func DefaultSubnetPrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	if addr.Is4() {
		p, _ := addr.Prefix(24)
		return p
	}
	p, _ := addr.Prefix(64)
	return p
}

// HostPrefix returns a single-host prefix (/32 for IPv4, /128 for IPv6).
func HostPrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, addr.BitLen())
}

// BanIP constructs a single-host ban action for a peer.
func BanIP(p PeerView, ttl time.Duration, rule, reason string) Action {
	return Action{
		Kind:   ActionBanIP,
		Target: HostPrefix(p.Addr),
		TTL:    ttl,
		Rule:   rule,
		Reason: reason,
		Peer:   p,
	}
}

// BanSubnet constructs a /24 (IPv4) or /64 (IPv6) subnet ban action for a peer.
func BanSubnet(p PeerView, ttl time.Duration, rule, reason string) Action {
	return Action{
		Kind:   ActionBanSubnet,
		Target: DefaultSubnetPrefix(p.Addr),
		TTL:    ttl,
		Rule:   rule,
		Reason: reason,
		Peer:   p,
	}
}
