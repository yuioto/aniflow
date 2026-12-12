package policy_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/internal/policy"
	"github.com/yuioto/aniflow/pkg/guard"
)

func TestExampleScriptsCompileAndEval(t *testing.T) {
	feedProg, err := policy.CompileFeedFile("../../examples/feed.expr")
	if err != nil {
		t.Fatalf("compile examples/feed.expr: %v", err)
	}
	manageProg, err := policy.CompileManageFile("../../examples/manage.expr")
	if err != nil {
		t.Fatalf("compile examples/manage.expr: %v", err)
	}
	peerRule, err := policy.CompilePeerRuleFile("../../examples/peer.expr")
	if err != nil {
		t.Fatalf("compile examples/peer.expr: %v", err)
	}

	// 1. Test feed.expr low-disk notify path.
	lowDiskActions, err := feedProg.Eval(policy.FeedEnv{
		Items: []model.FeedItem{{Title: "ep1"}},
		Sys:   model.SystemView{EffectiveDiskFree: 5 * 1024 * 1024 * 1024},
	})
	if err != nil {
		t.Fatalf("eval feed.expr (low disk): %v", err)
	}
	if len(lowDiskActions) != 1 || lowDiskActions[0].Kind != model.ActionNotify || lowDiskActions[0].DedupKey != "disk-low" {
		t.Fatalf("expected disk-low notify action, got %+v", lowDiskActions)
	}

	// 2. Test feed.expr normal download path with episode dedup.
	items := []model.FeedItem{
		{
			FeedName: "mikan",
			GUID:     "g1",
			Title:    "[LoliHouse] Sousou no Frieren - 05 [1080p]",
			Parsed:   model.ParsedAnime{Fansub: "LoliHouse", Anime: "Sousou no Frieren", Episode: 5, Resolution: "1080p", Valid: true},
		},
		{
			FeedName: "mikan",
			GUID:     "g2",
			Title:    "[ANi] Sousou no Frieren - 04 [1080p]",
			Parsed:   model.ParsedAnime{Fansub: "ANi", Anime: "Sousou no Frieren", Episode: 4, Resolution: "1080p", Valid: true},
		},
	}
	history := []model.HistoryItem{
		{InfoHash: "old4", State: model.StateDeleted, Parsed: model.ParsedAnime{Anime: "Sousou no Frieren", Episode: 4}},
	}
	dlActions, err := feedProg.Eval(policy.FeedEnv{
		Items:   items,
		History: history,
		Sys:     model.SystemView{EffectiveDiskFree: 100 * 1024 * 1024 * 1024},
	})
	if err != nil {
		t.Fatalf("eval feed.expr (download): %v", err)
	}
	if len(dlActions) != 1 || dlActions[0].Kind != model.ActionDownload || dlActions[0].Item.GUID != "g1" {
		t.Fatalf("expected only ep 5 download (ep 4 deduplicated by history), got %+v", dlActions)
	}
	if dlActions[0].Dir != "anime/Sousou no Frieren" {
		t.Fatalf("unexpected Dir: %q", dlActions[0].Dir)
	}

	// 3. Test manage.expr deletion on ratio >= 2.0 when upload speed is low.
	manageActions, err := manageProg.Eval(policy.ManageEnv{
		Torrents: []model.TorrentView{
			{
				InfoHash: "seed-done",
				Seeding:  true,
				Ratio:    2.5,
				Speed:    model.SpeedStats{Upload1m: 10 * 1024},
			},
			{
				InfoHash: "seed-busy",
				Seeding:  true,
				Ratio:    2.5,
				Speed:    model.SpeedStats{Upload1m: 500 * 1024}, // someone actively downloading -> keep!
			},
		},
		Sys: model.SystemView{DiskFree: 100 * 1024 * 1024 * 1024},
	})
	if err != nil {
		t.Fatalf("eval manage.expr: %v", err)
	}
	if len(manageActions) != 1 || manageActions[0].Kind != model.ActionDelete || manageActions[0].InfoHash != "seed-done" {
		t.Fatalf("expected only seed-done to be deleted, got %+v", manageActions)
	}

	// 4. Test peer.expr via guard.Rule interface.
	peerActs := peerRule.Evaluate(context.Background(), []guard.PeerView{
		{
			ConnID:            1,
			Addr:              netip.MustParseAddr("198.51.100.88"),
			ConnAge:           time.Minute,
			UploadedTotalToIP: 300 * 1024 * 1024,
			Progress:          0.0,
		},
	})
	if len(peerActs) != 1 || peerActs[0].Kind != guard.ActionBanIP {
		t.Fatalf("expected 1 ban_ip action from peer.expr, got %+v", peerActs)
	}
}
