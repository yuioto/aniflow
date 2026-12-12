package store_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/internal/store"
	"github.com/yuioto/aniflow/pkg/guard"
)

func TestStoreLifecycleTombstoneAndCooldown(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "aniflow.db"))
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer st.Close()

	now := time.Now().Truncate(time.Second)

	// 1. Upsert active torrent with metainfo blob.
	err = st.UpsertTorrent(ctx, store.TorrentRecord{
		InfoHash:     "deadbeef",
		Name:         "Frieren - 01",
		FeedName:     "mikan",
		State:        model.StateDownloading,
		SaveDir:      "/data/anime/Frieren",
		Tags:         []string{"mikan", "LoliHouse"},
		Parsed:       model.ParsedAnime{Anime: "Frieren", Episode: 1, Resolution: "1080p", Valid: true},
		OwnedFiles:   []string{"ep01.mkv"},
		MetaInfoBlob: []byte("fake-torrent-bytes"),
		AddedAt:      now,
	})
	if err != nil {
		t.Fatalf("UpsertTorrent: %v", err)
	}

	active, err := st.ListActiveTorrents(ctx)
	if err != nil || len(active) != 1 || string(active[0].MetaInfoBlob) != "fake-torrent-bytes" {
		t.Fatalf("unexpected active torrents: %+v, err=%v", active, err)
	}

	// 2. Mark tombstone -> must not appear in active list, MUST appear in history, and metainfo_blob cleared.
	if err := st.MarkTorrentTombstone(ctx, "deadbeef", model.StateDeleted, "seed reached", now.Add(time.Hour)); err != nil {
		t.Fatalf("MarkTorrentTombstone: %v", err)
	}
	active, _ = st.ListActiveTorrents(ctx)
	if len(active) != 0 {
		t.Fatalf("tombstoned torrent must not be in active list, got %d", len(active))
	}
	got, err := st.GetTorrent(ctx, "deadbeef")
	if err != nil || got == nil || got.State != model.StateDeleted || len(got.MetaInfoBlob) != 0 {
		t.Fatalf("expected deleted tombstone with nil metainfo_blob, got %+v, err=%v", got, err)
	}
	hist, err := st.ListHistory(ctx)
	if err != nil || len(hist) != 1 || hist[0].State != model.StateDeleted {
		t.Fatalf("expected tombstone in history, got %+v, err=%v", hist, err)
	}

	// 3. Cooldown deduplication.
	ok, err := st.CheckAndTouchCooldown(ctx, "disk-low", 6*time.Hour, now)
	if err != nil || !ok {
		t.Fatalf("first cooldown check should pass: ok=%v err=%v", ok, err)
	}
	ok, err = st.CheckAndTouchCooldown(ctx, "disk-low", 6*time.Hour, now.Add(2*time.Hour))
	if err != nil || ok {
		t.Fatalf("second check within 6h cooldown should be suppressed: ok=%v err=%v", ok, err)
	}
	ok, err = st.CheckAndTouchCooldown(ctx, "disk-low", 6*time.Hour, now.Add(6*time.Hour))
	if err != nil || !ok {
		t.Fatalf("check after 6h cooldown should pass again: ok=%v err=%v", ok, err)
	}

	// 4. Ban persistence round-trip.
	ban := guard.BanRecord{
		Prefix:    netip.MustParsePrefix("198.51.100.7/32"),
		Rule:      "builtin.client_blacklist",
		Reason:    "xunlei",
		BannedAt:  now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := st.SaveBan(ctx, ban); err != nil {
		t.Fatalf("SaveBan: %v", err)
	}
	bans, err := st.LoadActiveBans(ctx, now.Add(time.Hour))
	if err != nil || len(bans) != 1 || bans[0].Prefix != ban.Prefix {
		t.Fatalf("LoadActiveBans = %+v, err=%v", bans, err)
	}
}
