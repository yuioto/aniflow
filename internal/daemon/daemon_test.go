package daemon

import (
	"testing"

	"github.com/yuioto/aniflow/internal/model"
)

func TestResolveActionConflicts(t *testing.T) {
	in := []model.Action{
		{Kind: model.ActionLimit, InfoHash: "aaa", MaxUp: 100},
		{Kind: model.ActionPause, InfoHash: "aaa"},
		{Kind: model.ActionDelete, InfoHash: "aaa", Reason: "done"},
		{Kind: model.ActionDrop, InfoHash: "bbb"},
		{Kind: model.ActionLimit, InfoHash: "bbb", MaxUp: 200},
		{Kind: model.ActionNotify, DedupKey: "disk-low", Message: "low"},
	}

	got := resolveActionConflicts(in)
	if len(got) != 3 {
		t.Fatalf("expected 3 resolved actions (aaa, bbb, notify), got %d: %+v", len(got), got)
	}
	if got[0].InfoHash != "aaa" || got[0].Kind != model.ActionDelete {
		t.Fatalf("expected delete to win for aaa, got %+v", got[0])
	}
	if got[1].InfoHash != "bbb" || got[1].Kind != model.ActionDrop {
		t.Fatalf("expected drop to win for bbb, got %+v", got[1])
	}
	if got[2].Kind != model.ActionNotify || got[2].DedupKey != "disk-low" {
		t.Fatalf("expected passthrough notify action, got %+v", got[2])
	}
}
