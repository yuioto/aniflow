package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yuioto/aniflow/internal/config"
)

func TestLoadExampleConfig(t *testing.T) {
	t.Setenv("MIKAN_RSS_URL", "https://example.com/rss?token=secret")

	cfg, err := config.Load("../../aniflow.example.toml")
	if err != nil {
		t.Fatalf("Load example config failed: %v", err)
	}
	if cfg.ListenPort != 42069 {
		t.Fatalf("ListenPort = %d, want 42069", cfg.ListenPort)
	}
	if cfg.ManageInterval.Duration != time.Minute {
		t.Fatalf("ManageInterval = %v, want 1m", cfg.ManageInterval.Duration)
	}
	if len(cfg.Feeds) != 1 || cfg.Feeds[0].URL != "https://example.com/rss?token=secret" {
		t.Fatalf("unexpected Feeds: %+v", cfg.Feeds)
	}
	if cfg.Guard.Interval.Duration != 5*time.Second || !cfg.Guard.Enabled {
		t.Fatalf("unexpected Guard config: %+v", cfg.Guard)
	}

	// Verify bare '$' without braces is untouched.
	tmp := filepath.Join(t.TempDir(), "c.toml")
	content := `
data_dir = "./d"
state_dir = "./s"
[[feeds]]
name = "f1"
url = "https://example.com/a?x=$bare&y=${MIKAN_RSS_URL}"
`
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := config.Load(tmp)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://example.com/a?x=$bare&y=https://example.com/rss?token=secret"
	if cfg2.Feeds[0].URL != want {
		t.Fatalf("URL = %q, want %q", cfg2.Feeds[0].URL, want)
	}
}

func TestXDGDefaultPaths(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(base, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(base, "run"))

	if got, want := config.DefaultConfigPath(), filepath.Join(base, "cfg", "aniflow", "aniflow.toml"); got != want {
		t.Fatalf("DefaultConfigPath = %q, want %q", got, want)
	}

	tmp := filepath.Join(base, "minimal.toml")
	if err := os.WriteFile(tmp, []byte("listen_port = 42069\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(tmp)
	if err != nil {
		t.Fatalf("Load minimal config: %v", err)
	}
	if want := filepath.Join(base, "data", "aniflow"); cfg.DataDir != want {
		t.Fatalf("DataDir = %q, want %q", cfg.DataDir, want)
	}
	if want := filepath.Join(base, "state", "aniflow"); cfg.StateDir != want {
		t.Fatalf("StateDir = %q, want %q", cfg.StateDir, want)
	}
	if want := filepath.Join(base, "run", "aniflow.sock"); cfg.SocketPath != want {
		t.Fatalf("SocketPath = %q, want %q", cfg.SocketPath, want)
	}
}
