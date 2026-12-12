package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Duration wraps time.Duration for clean TOML string decoding (e.g. "15m", "5s").
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == "" {
		d.Duration = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

type Config struct {
	DataDir    string `toml:"data_dir"`
	StateDir   string `toml:"state_dir"`
	ListenPort int    `toml:"listen_port"`
	SocketPath string `toml:"socket_path"`

	HTTPProxy string `toml:"http_proxy"`
	BTProxy   string `toml:"bt_proxy"`

	FeedScript     string   `toml:"feed_script"`
	ManageScript   string   `toml:"manage_script"`
	PeerScript     string   `toml:"peer_script"`
	ManageInterval Duration `toml:"manage_interval"`

	MaxDeletesPerTick int   `toml:"max_deletes_per_tick"`
	MinFreeBytes      int64 `toml:"min_free_bytes"`

	// Connection limits tuned for low-RAM VPS by default.
	MaxConnsPerTorrent      int `toml:"max_conns_per_torrent"`
	MaxHalfOpenPerTorrent   int `toml:"max_half_open_per_torrent"`
	GlobalMaxDownloadBytes  int64 `toml:"global_max_download_bytes"`
	GlobalMaxUploadBytes    int64 `toml:"global_max_upload_bytes"`

	Guard  GuardConfig  `toml:"guard"`
	WebDAV WebDAVConfig `toml:"webdav"`
	Feeds  []FeedConfig `toml:"feeds"`
	Hooks  []HookConfig `toml:"hooks"`
}

type WebDAVConfig struct {
	Enabled bool   `toml:"enabled"`
	Listen  string `toml:"listen"` // e.g. "127.0.0.1:42070" behind Caddy HTTPS
	Prefix  string `toml:"prefix"` // optional URL path prefix
	RootDir string `toml:"root_dir"` // defaults to data_dir
}

type GuardConfig struct {
	Enabled      bool     `toml:"enabled"`
	DryRun       bool     `toml:"dry_run"`
	BuiltinRules bool     `toml:"builtin_rules"`
	Interval     Duration `toml:"interval"`
	Blocklists   []string `toml:"blocklists"`
}

type FeedConfig struct {
	Name     string   `toml:"name"`
	URL      string   `toml:"url"`
	Interval Duration `toml:"interval"`
}

type HookConfig struct {
	Name    string            `toml:"name"`
	Type    string            `toml:"type"` // "webhook" | "exec"
	URL     string            `toml:"url"`
	Headers map[string]string `toml:"headers"`
	Command []string          `toml:"command"`
	Events  []string          `toml:"events"`
	Timeout Duration          `toml:"timeout"`
}

// Load reads, expands ${ENV} variables in, decodes, defaults, and validates a TOML config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	expanded := expandBracedEnv(string(raw))
	cfg := defaultConfig()
	if _, err := toml.Decode(expanded, &cfg); err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
	}

	baseDir := filepath.Dir(path)
	cfg.resolvePaths(baseDir)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// DefaultConfigPath returns $XDG_CONFIG_HOME/aniflow/aniflow.toml
// (falling back to ~/.config/aniflow/aniflow.toml).
func DefaultConfigPath() string {
	return filepath.Join(xdgDir("XDG_CONFIG_HOME", ".config"), "aniflow", "aniflow.toml")
}

func xdgDir(envKey, fallbackRel string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, fallbackRel)
	}
	return "."
}

func defaultConfig() Config {
	dataDir := filepath.Join(xdgDir("XDG_DATA_HOME", filepath.Join(".local", "share")), "aniflow")
	stateDir := filepath.Join(xdgDir("XDG_STATE_HOME", filepath.Join(".local", "state")), "aniflow")
	return Config{
		DataDir:               dataDir,
		StateDir:              stateDir,
		ListenPort:            42069,
		ManageInterval:        Duration{Duration: time.Minute},
		MaxDeletesPerTick:     5,
		MinFreeBytes:          5 * 1024 * 1024 * 1024, // 5 GiB
		MaxConnsPerTorrent:    40,
		MaxHalfOpenPerTorrent: 15,
		Guard: GuardConfig{
			Enabled:      true,
			BuiltinRules: true,
			Interval:     Duration{Duration: 5 * time.Second},
		},
	}
}

func (c *Config) resolvePaths(baseDir string) {
	resolve := func(p string) string {
		if p == "" {
			return ""
		}
		if strings.HasPrefix(p, "~/") {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				p = filepath.Join(home, p[2:])
			}
		}
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Clean(filepath.Join(baseDir, p))
	}
	c.DataDir = resolve(c.DataDir)
	c.StateDir = resolve(c.StateDir)
	if c.SocketPath == "" {
		if rt := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); rt != "" {
			c.SocketPath = filepath.Join(rt, "aniflow.sock")
		} else {
			c.SocketPath = filepath.Join(c.StateDir, "aniflow.sock")
		}
	} else {
		c.SocketPath = resolve(c.SocketPath)
	}
	c.FeedScript = resolve(c.FeedScript)
	c.ManageScript = resolve(c.ManageScript)
	c.PeerScript = resolve(c.PeerScript)
	for i := range c.Guard.Blocklists {
		c.Guard.Blocklists[i] = resolve(c.Guard.Blocklists[i])
	}
	for i := range c.Feeds {
		if c.Feeds[i].Interval.Duration <= 0 {
			c.Feeds[i].Interval.Duration = 15 * time.Minute
		}
	}
	for i := range c.Hooks {
		if c.Hooks[i].Timeout.Duration <= 0 {
			c.Hooks[i].Timeout.Duration = 15 * time.Second
		}
	}
	if c.WebDAV.Enabled {
		if strings.TrimSpace(c.WebDAV.Listen) == "" {
			c.WebDAV.Listen = "127.0.0.1:42070"
		}
		if strings.TrimSpace(c.WebDAV.RootDir) == "" {
			c.WebDAV.RootDir = c.DataDir
		} else {
			c.WebDAV.RootDir = resolve(c.WebDAV.RootDir)
		}
	}
	if c.Guard.Interval.Duration <= 0 {
		c.Guard.Interval.Duration = 5 * time.Second
	}
	if c.ManageInterval.Duration <= 0 {
		c.ManageInterval.Duration = time.Minute
	}
}

func (c *Config) Validate() error {
	if c.DataDir == "" {
		return fmt.Errorf("config: data_dir is required")
	}
	if c.StateDir == "" {
		return fmt.Errorf("config: state_dir is required")
	}
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return fmt.Errorf("config: listen_port %d out of range", c.ListenPort)
	}
	feedNames := make(map[string]struct{}, len(c.Feeds))
	for i, f := range c.Feeds {
		if strings.TrimSpace(f.Name) == "" {
			return fmt.Errorf("config: feeds[%d].name is required", i)
		}
		if _, dup := feedNames[f.Name]; dup {
			return fmt.Errorf("config: duplicate feed name %q", f.Name)
		}
		feedNames[f.Name] = struct{}{}
		if strings.TrimSpace(f.URL) == "" {
			return fmt.Errorf("config: feeds[%d] (%s) url is required", i, f.Name)
		}
	}
	for i, h := range c.Hooks {
		if strings.TrimSpace(h.Name) == "" {
			return fmt.Errorf("config: hooks[%d].name is required", i)
		}
		switch h.Type {
		case "webhook":
			if h.URL == "" {
				return fmt.Errorf("config: hook %q (webhook) requires url", h.Name)
			}
		case "exec":
			if len(h.Command) == 0 {
				return fmt.Errorf("config: hook %q (exec) requires command", h.Name)
			}
		default:
			return fmt.Errorf("config: hook %q has unsupported type %q", h.Name, h.Type)
		}
	}
	return nil
}

// expandBracedEnv expands only ${VAR} references so bare '$' characters in tokens/regexes are untouched.
func expandBracedEnv(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			if end := strings.IndexByte(s[i+2:], '}'); end >= 0 {
				key := s[i+2 : i+2+end]
				b.WriteString(os.Getenv(key))
				i = i + 2 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
