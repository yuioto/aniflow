package guard

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	mib = 1024 * 1024
	kib = 1024
)

// BuiltinRules returns the default set of lightweight anti-leech rules:
//   - ClientBlacklistRule (known leechers + forged client check)
//   - ProgressCheatRule (cross-reconnect over-upload, 0% ghost leecher, progress regression)
//   - MultiDialRule (same-subnet low-progress leech swarm)
func BuiltinRules() []Rule {
	return []Rule{
		DefaultClientBlacklistRule(),
		DefaultProgressCheatRule(),
		DefaultMultiDialRule(),
	}
}

// ClientBlacklistRule bans known leeching BitTorrent clients by PeerID prefix,
// ClientName keyword, or forged PeerID/ClientName mismatch.
type ClientBlacklistRule struct {
	PeerIDPrefixes      []string
	ClientNameKeywords  []string
	CheckForgedClients  bool
	BanTTL              time.Duration
}

// DefaultClientBlacklistRule returns a ClientBlacklistRule preloaded with common
// public-swarm leeching client signatures.
func DefaultClientBlacklistRule() *ClientBlacklistRule {
	return &ClientBlacklistRule{
		PeerIDPrefixes: []string{
			"-XL", "-SD", // Xunlei / Thunder
			"-XF", "-QD", // QQDownload / Xuanfeng
			"-BD", "-BN", // Baidu Netdisk / Baidu
			"-DL", // Dandanplay/leecher variants
			"-HP", // HP/fake torrent leecher
			"-GT0002",
			"-GT0003",
		},
		ClientNameKeywords: []string{
			"xunlei",
			"thunder",
			"qqdownload",
			"baidu",
			"mediaget",
			"taipei-torrent",
			"gt0002",
			"gt0003",
			"dt/torrent",
			"hp/torrent",
			"flashget",
			"offline downloader",
		},
		CheckForgedClients: true,
		BanTTL:             24 * time.Hour,
	}
}

func (r *ClientBlacklistRule) Name() string { return "builtin.client_blacklist" }

func (r *ClientBlacklistRule) Evaluate(_ context.Context, peers []PeerView) []Action {
	ttl := r.BanTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	var actions []Action

	for _, p := range peers {
		if reason, bad := r.match(p); bad {
			actions = append(actions, BanIP(p, ttl, r.Name(), reason))
		}
	}
	return actions
}

func (r *ClientBlacklistRule) match(p PeerView) (string, bool) {
	for _, pref := range r.PeerIDPrefixes {
		if pref != "" && strings.HasPrefix(p.PeerID, pref) {
			return fmt.Sprintf("blacklisted peer_id prefix %q", pref), true
		}
	}
	lowerName := strings.ToLower(p.ClientName)
	for _, kw := range r.ClientNameKeywords {
		if kw != "" && strings.Contains(lowerName, kw) {
			return fmt.Sprintf("blacklisted client %q", p.ClientName), true
		}
	}
	if r.CheckForgedClients && lowerName != "" {
		if strings.HasPrefix(p.PeerID, "-qB") && !strings.Contains(lowerName, "qbittorrent") {
			return fmt.Sprintf("forged qBittorrent peer_id with client %q", p.ClientName), true
		}
		if strings.HasPrefix(p.PeerID, "-TR") && !strings.Contains(lowerName, "transmission") {
			return fmt.Sprintf("forged Transmission peer_id with client %q", p.ClientName), true
		}
		if strings.HasPrefix(p.PeerID, "-DE") && !strings.Contains(lowerName, "deluge") {
			return fmt.Sprintf("forged Deluge peer_id with client %q", p.ClientName), true
		}
	}
	return "", false
}

// ProgressCheatRule detects cross-reconnect progress cheating, 0% ghost leechers,
// and suspicious progress regression while respecting piece-size granularity.
type ProgressCheatRule struct {
	GracePeriod     time.Duration
	MinGhostBytes   int64
	PieceMultiplier int64
	OverUploadRatio float64
	BanTTL          time.Duration
}

// DefaultProgressCheatRule returns a conservative ProgressCheatRule that avoids
// false positives on large-piece torrents and freshly connected peers.
func DefaultProgressCheatRule() *ProgressCheatRule {
	return &ProgressCheatRule{
		GracePeriod:     15 * time.Second,
		MinGhostBytes:   64 * mib,
		PieceMultiplier: 3,
		OverUploadRatio: 1.15,
		BanTTL:          48 * time.Hour,
	}
}

func (r *ProgressCheatRule) Name() string { return "builtin.progress_cheat" }

func (r *ProgressCheatRule) Evaluate(_ context.Context, peers []PeerView) []Action {
	ttl := r.BanTTL
	if ttl <= 0 {
		ttl = 48 * time.Hour
	}
	minBytes := r.MinGhostBytes
	if minBytes <= 0 {
		minBytes = 64 * mib
	}
	mult := r.PieceMultiplier
	if mult <= 0 {
		mult = 3
	}
	overRatio := r.OverUploadRatio
	if overRatio <= 1.0 {
		overRatio = 1.15
	}

	var actions []Action
	for _, p := range peers {
		if p.IsSeed || p.ConnAge < r.GracePeriod {
			continue
		}

		threshold := max(minBytes, p.PieceLength*mult)

		if p.TorrentSize > 0 && p.UploadedTotalToIP >= threshold &&
			float64(p.UploadedTotalToIP) > float64(p.TorrentSize)*overRatio {
			actions = append(actions, BanIP(p, ttl, r.Name(),
				fmt.Sprintf("over-uploaded %d bytes (>%.2fx of torrent %d)", p.UploadedTotalToIP, overRatio, p.TorrentSize)))
			continue
		}

		if p.UploadedTotalToIP >= threshold && p.Progress < 0.01 {
			actions = append(actions, BanIP(p, ttl, r.Name(),
				fmt.Sprintf("ghost leecher: uploaded %d bytes at %.2f%% progress", p.UploadedTotalToIP, p.Progress*100)))
			continue
		}

		if p.ProgressRegressed && p.UploadedTotalToIP >= threshold/2 {
			actions = append(actions, BanIP(p, ttl, r.Name(),
				fmt.Sprintf("progress regressed from %.2f%% to %.2f%% after %d bytes", p.MaxProgress*100, p.Progress*100, p.UploadedTotalToIP)))
		}
	}
	return actions
}

// MultiDialRule detects multi-dialing / IP-swarming leechers coming from the same
// /24 (IPv4) or /64 (IPv6) subnet on the same torrent.
type MultiDialRule struct {
	GracePeriod    time.Duration
	MinPeers       int
	MinUploadSpeed int64
	BanTTL         time.Duration
}

// DefaultMultiDialRule returns a conservative subnet ban rule with short TTL to
// minimize impact on shared CGNAT users.
func DefaultMultiDialRule() *MultiDialRule {
	return &MultiDialRule{
		GracePeriod:    15 * time.Second,
		MinPeers:       5,
		MinUploadSpeed: 32 * kib,
		BanTTL:         6 * time.Hour,
	}
}

func (r *MultiDialRule) Name() string { return "builtin.multi_dial" }

func (r *MultiDialRule) Evaluate(_ context.Context, peers []PeerView) []Action {
	ttl := r.BanTTL
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	minPeers := r.MinPeers
	if minPeers <= 1 {
		minPeers = 5
	}

	var actions []Action
	for _, p := range peers {
		if p.IsSeed || p.ConnAge < r.GracePeriod {
			continue
		}
		if p.SameSubnetLowProgressPeers >= minPeers && p.UploadSpeed >= r.MinUploadSpeed {
			actions = append(actions, BanSubnet(p, ttl, r.Name(),
				fmt.Sprintf("multi-dialing swarm: %d low-progress peers in %s", p.SameSubnetLowProgressPeers, p.Subnet)))
		}
	}
	return actions
}
