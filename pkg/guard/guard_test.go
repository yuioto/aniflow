package guard_test

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yuioto/aniflow/pkg/guard"
)

func TestBlocklistStaticAndDynamic(t *testing.T) {
	raw := `
# Comment line
// Another comment
198.51.100.10
198.51.100.11
198.51.100.12-198.51.100.20
PeerGuardian Bad Peers:203.0.113.0-203.0.113.127
203.0.113.64/26
2001:db8:bad::/48
malformed-line-ignored
`
	ranges, err := guard.ParseBlocklist(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseBlocklist error: %v", err)
	}
	if len(ranges) != 6 {
		t.Fatalf("expected 6 parsed ranges, got %d", len(ranges))
	}

	bl := guard.NewBlocklist()
	bl.SetStatic(ranges, "community")
	// 198.51.100.10..20 merges into 1, 203.0.113.0..127 merges into 1, plus 1 IPv6 => 3 merged ranges.
	if got := bl.StaticCount(); got != 3 {
		t.Fatalf("expected 3 merged static ranges, got %d", got)
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// IPv4 static match and IPv4-mapped IPv6 unmapping.
	if _, ok := bl.LookupAt(netip.MustParseAddr("198.51.100.15"), now); !ok {
		t.Fatalf("expected 198.51.100.15 to be statically blocked")
	}
	if _, ok := bl.LookupAt(netip.MustParseAddr("::ffff:198.51.100.15"), now); !ok {
		t.Fatalf("expected IPv4-mapped ::ffff:198.51.100.15 to be statically blocked")
	}
	if _, ok := bl.LookupAt(netip.MustParseAddr("2001:db8:bad::1234"), now); !ok {
		t.Fatalf("expected IPv6 static match")
	}
	if _, ok := bl.LookupAt(netip.MustParseAddr("198.51.100.99"), now); ok {
		t.Fatalf("expected 198.51.100.99 to be allowed")
	}

	// Loopback allowlist protection.
	if ok := bl.Ban(guard.BanRecord{
		Prefix:   netip.MustParsePrefix("127.0.0.1/32"),
		BannedAt: now,
	}); ok {
		t.Fatalf("loopback IP must never be banned")
	}
	if ok := bl.Ban(guard.BanRecord{
		Prefix:   netip.MustParsePrefix("127.0.0.0/24"),
		BannedAt: now,
	}); ok {
		t.Fatalf("prefix overlapping allowlist must not be banned")
	}

	// Dynamic ban + TTL expiry + Sweep.
	dynIP := netip.MustParseAddr("192.0.2.42")
	if !bl.Ban(guard.BanRecord{
		Prefix:    guard.HostPrefix(dynIP),
		Rule:      "test",
		Reason:    "bad",
		BannedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}) {
		t.Fatalf("expected dynamic ban to succeed")
	}
	if rec, ok := bl.LookupAt(dynIP, now.Add(30*time.Minute)); !ok || rec.Reason != "bad" {
		t.Fatalf("expected dynamic ban to be active")
	}
	if _, ok := bl.LookupAt(dynIP, now.Add(time.Hour)); ok {
		t.Fatalf("expected dynamic ban to expire at 1h")
	}
	if swept := bl.Sweep(now.Add(time.Hour)); swept != 1 {
		t.Fatalf("expected 1 swept ban, got %d", swept)
	}
}

func TestLedgerDeltaAndCrossReconnectAndLRU(t *testing.T) {
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ledger := guard.NewLedger(3, time.Hour)
	ip := netip.MustParseAddr("198.51.100.50")

	// Tick 1: ConnID=1 uploaded 10 MiB.
	views := ledger.Update([]guard.PeerSample{{
		ConnID:      1,
		InfoHash:    "hash-a",
		Addr:        ip,
		Uploaded:    10 * 1024 * 1024,
		Progress:    0.10,
		ConnectedAt: base,
	}}, base.Add(10*time.Second))
	if views[0].UploadedTotalToIP != 10*1024*1024 {
		t.Fatalf("tick1 UploadedTotalToIP = %d, want 10 MiB", views[0].UploadedTotalToIP)
	}

	// Tick 2: Same ConnID=1 cumulative uploaded is 15 MiB -> delta must be 5 MiB (total 15, NOT 25!).
	views = ledger.Update([]guard.PeerSample{{
		ConnID:      1,
		InfoHash:    "hash-a",
		Addr:        ip,
		Uploaded:    15 * 1024 * 1024,
		Progress:    0.15,
		ConnectedAt: base,
	}}, base.Add(20*time.Second))
	if views[0].UploadedTotalToIP != 15*1024*1024 {
		t.Fatalf("tick2 UploadedTotalToIP = %d, want 15 MiB (no double counting)", views[0].UploadedTotalToIP)
	}
	if views[0].ReconnectCount != 0 {
		t.Fatalf("expected ReconnectCount=0, got %d", views[0].ReconnectCount)
	}

	// Tick 3: Peer reconnects with ConnID=2, resets progress to 0%, uploads 20 MiB -> total 35 MiB + regressed!
	views = ledger.Update([]guard.PeerSample{{
		ConnID:      2,
		InfoHash:    "hash-a",
		Addr:        ip,
		Uploaded:    20 * 1024 * 1024,
		Progress:    0.00,
		ConnectedAt: base.Add(25 * time.Second),
	}}, base.Add(30*time.Second))
	if views[0].UploadedTotalToIP != 35*1024*1024 {
		t.Fatalf("tick3 UploadedTotalToIP = %d, want 35 MiB", views[0].UploadedTotalToIP)
	}
	if views[0].ReconnectCount != 1 {
		t.Fatalf("expected ReconnectCount=1, got %d", views[0].ReconnectCount)
	}
	if !views[0].ProgressRegressed {
		t.Fatalf("expected ProgressRegressed=true after reset from 15%% to 0%%")
	}

	// Bounded LRU capacity test (capacity = 3).
	for i := 1; i <= 5; i++ {
		ledger.Update([]guard.PeerSample{{
			ConnID:   uint64(100 + i),
			InfoHash: fmt.Sprintf("hash-%d", i),
			Addr:     netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i)),
		}}, base.Add(time.Duration(40+i)*time.Second))
	}
	if ledger.Len() != 3 {
		t.Fatalf("expected ledger capped at 3, got %d", ledger.Len())
	}
}

func TestBuiltinRulesAndEngine(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var events []guard.BanEvent

	eng := guard.New(
		guard.WithBuiltinRules(),
		guard.WithClock(func() time.Time { return now }),
		guard.WithOnBan(func(ev guard.BanEvent) { events = append(events, ev) }),
	)

	samples := []guard.PeerSample{
		// Legitimate qBittorrent peer.
		{
			ConnID:      1,
			InfoHash:    "anime-1",
			Addr:        netip.MustParseAddr("198.51.100.1"),
			PeerID:      "-qB4650-xxxxxxxxxxxx",
			ClientName:  "qBittorrent/4.6.5",
			Progress:    0.20,
			Uploaded:    10 * 1024 * 1024,
			TorrentSize: 500 * 1024 * 1024,
			PieceLength: 4 * 1024 * 1024,
			ConnectedAt: now.Add(-time.Minute),
		},
		// Xunlei leecher.
		{
			ConnID:      2,
			InfoHash:    "anime-1",
			Addr:        netip.MustParseAddr("198.51.100.2"),
			PeerID:      "-XL0018-xxxxxxxxxxxx",
			ClientName:  "Xunlei 0.0.1.8",
			Progress:    0.0,
			ConnectedAt: now.Add(-time.Second),
		},
		// Forged qBittorrent PeerID with non-qBittorrent ClientName.
		{
			ConnID:      3,
			InfoHash:    "anime-1",
			Addr:        netip.MustParseAddr("198.51.100.3"),
			PeerID:      "-qB4650-yyyyyyyyyyyy",
			ClientName:  "UnknownCustomBot/1.0",
			Progress:    0.0,
			ConnectedAt: now.Add(-time.Minute),
		},
		// Fresh connection with large piece size (should NOT be banned before grace period).
		{
			ConnID:      4,
			InfoHash:    "anime-1",
			Addr:        netip.MustParseAddr("198.51.100.4"),
			PeerID:      "-TR4050-xxxxxxxxxxxx",
			ClientName:  "Transmission 4.0.5",
			Progress:    0.0,
			Uploaded:    80 * 1024 * 1024,
			TorrentSize: 1024 * 1024 * 1024,
			PieceLength: 16 * 1024 * 1024,
			ConnectedAt: now.Add(-5 * time.Second), // < 15s grace
		},
		// Ghost leecher past grace period with >64MiB uploaded at 0% progress.
		{
			ConnID:      5,
			InfoHash:    "anime-1",
			Addr:        netip.MustParseAddr("198.51.100.5"),
			PeerID:      "-TR4050-zzzzzzzzzzzz",
			ClientName:  "Transmission 4.0.5",
			Progress:    0.0,
			Uploaded:    80 * 1024 * 1024,
			TorrentSize: 1024 * 1024 * 1024,
			PieceLength: 4 * 1024 * 1024,
			ConnectedAt: now.Add(-time.Minute),
		},
	}

	res := eng.Inspect(context.Background(), samples)

	if _, bad := res.BannedConnIDs[1]; bad {
		t.Fatalf("legitimate qBittorrent peer should not be banned")
	}
	if _, bad := res.BannedConnIDs[2]; !bad {
		t.Fatalf("Xunlei peer should be banned")
	}
	if _, bad := res.BannedConnIDs[3]; !bad {
		t.Fatalf("forged qBittorrent peer should be banned")
	}
	if _, bad := res.BannedConnIDs[4]; bad {
		t.Fatalf("fresh peer within grace period should not be banned")
	}
	if _, bad := res.BannedConnIDs[5]; !bad {
		t.Fatalf("ghost leecher past grace period should be banned")
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 ban events, got %d", len(events))
	}
}

func TestMultiDialRuleAndDryRun(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	makeSwarm := func() []guard.PeerSample {
		out := make([]guard.PeerSample, 0, 5)
		for i := 1; i <= 5; i++ {
			out = append(out, guard.PeerSample{
				ConnID:      uint64(i),
				InfoHash:    "anime-hot",
				Addr:        netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i)),
				PeerID:      fmt.Sprintf("-TR4050-00000000000%d", i),
				ClientName:  "Transmission 4.0.5",
				Progress:    0.01,
				UploadSpeed: 100 * 1024, // 100 KiB/s
				ConnectedAt: now.Add(-time.Minute),
			})
		}
		return out
	}

	// Dry-run mode emits event without mutating blocklist or banning connections.
	dry := guard.New(
		guard.WithBuiltinRules(),
		guard.WithDryRun(true),
		guard.WithClock(func() time.Time { return now }),
	)
	dryRes := dry.Inspect(context.Background(), makeSwarm())
	if len(dryRes.Events) != 1 || !dryRes.Events[0].DryRun {
		t.Fatalf("expected 1 dry-run subnet event, got %+v", dryRes.Events)
	}
	if len(dryRes.BannedConnIDs) != 0 {
		t.Fatalf("dry-run must not mark connections for closing")
	}
	if _, blocked := dry.Blocklist().LookupAt(netip.MustParseAddr("203.0.113.99"), now); blocked {
		t.Fatalf("dry-run must not mutate blocklist")
	}

	// Enforced mode bans the entire /24 subnet and marks all 5 connections.
	live := guard.New(
		guard.WithBuiltinRules(),
		guard.WithClock(func() time.Time { return now }),
	)
	liveRes := live.Inspect(context.Background(), makeSwarm())
	if len(liveRes.BannedConnIDs) != 5 {
		t.Fatalf("expected all 5 multi-dialing connections to be banned, got %d", len(liveRes.BannedConnIDs))
	}
	if _, blocked := live.Blocklist().LookupAt(netip.MustParseAddr("203.0.113.200"), now); !blocked {
		t.Fatalf("expected entire 203.0.113.0/24 subnet to be blocked")
	}
}
