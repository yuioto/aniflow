package bt_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yuioto/aniflow/internal/bt"
	"github.com/yuioto/aniflow/internal/config"
)

func TestDeleteOwnedFilesPreservesSiblingsAndBlocksTraversal(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	stateDir := filepath.Join(tmp, "state")
	animeDir := filepath.Join(dataDir, "anime", "Frieren")
	if err := os.MkdirAll(animeDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ep1 := filepath.Join(animeDir, "ep01.mkv")
	ep2 := filepath.Join(animeDir, "ep02.mkv")
	outside := filepath.Join(tmp, "important.txt")
	for _, p := range []string{ep1, ep2, outside} {
		if err := os.WriteFile(p, []byte("video"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := &config.Config{
		DataDir:               dataDir,
		StateDir:              stateDir,
		ListenPort:            0,
		MaxConnsPerTorrent:    10,
		MaxHalfOpenPerTorrent: 5,
	}
	eng, err := bt.NewEngine(cfg, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Deleting ep01 must NOT touch ep02 in the same shared anime directory!
	if err := eng.DeleteOwnedFiles(animeDir, []string{"ep01.mkv", "../../important.txt"}); err != nil {
		t.Fatalf("DeleteOwnedFiles: %v", err)
	}
	if _, err := os.Stat(ep1); !os.IsNotExist(err) {
		t.Fatalf("ep01.mkv should have been deleted")
	}
	if _, err := os.Stat(ep2); err != nil {
		t.Fatalf("sibling ep02.mkv MUST be preserved, stat err: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside file MUST NOT be deleted via traversal, stat err: %v", err)
	}

	// Deleting ep02 should also prune the now-empty Frieren directory cleanly.
	if err := eng.DeleteOwnedFiles(animeDir, []string{"ep02.mkv"}); err != nil {
		t.Fatalf("DeleteOwnedFiles ep02: %v", err)
	}
	if _, err := os.Stat(animeDir); !os.IsNotExist(err) {
		t.Fatalf("empty animeDir should have been pruned")
	}
}
