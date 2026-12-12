package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/yuioto/aniflow/internal/bt"
	"github.com/yuioto/aniflow/internal/config"
	"github.com/yuioto/aniflow/internal/daemon"
	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/internal/policy"
	"github.com/yuioto/aniflow/internal/rss"
	"github.com/yuioto/aniflow/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "check":
		err = cmdCheck(args)
	case "plan":
		err = cmdPlan(args)
	case "status":
		err = cmdStatus(args)
	case "inspect":
		err = cmdInspect(args)
	case "history":
		err = cmdHistory(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`aniflow — Programmable Anime RSS & BitTorrent Automation Daemon

Usage:
  aniflow run [-c aniflow.toml]                 Start the daemon
  aniflow check [-c aniflow.toml]               Validate config & type-check all .expr scripts
  aniflow plan feed [-c aniflow.toml]           Dry-run RSS fetch + feed.expr
  aniflow plan manage [-c aniflow.toml]         Dry-run manage.expr against running daemon
  aniflow status [-c aniflow.toml]              Show active torrents, speeds, ratios & bans
  aniflow inspect [-c aniflow.toml] [hash]      Print full TorrentView JSON for writing expr
  aniflow history [-c aniflow.toml] [-n 30]     Show recent audit log from SQLite`)
}

func parseConfigFlag(name string, args []string) (*config.Config, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfgPath := fs.String("c", config.DefaultConfigPath(), "path to config file")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, nil, err
	}
	return cfg, fs.Args(), nil
}

func cmdRun(args []string) error {
	cfg, _, err := parseConfigFlag("run", args)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	d, err := daemon.New(ctx, cfg)
	if err != nil {
		return err
	}
	return d.Run(ctx)
}

func cmdCheck(args []string) error {
	cfg, _, err := parseConfigFlag("check", args)
	if err != nil {
		return err
	}
	if cfg.FeedScript != "" {
		if _, err := policy.CompileFeedFile(cfg.FeedScript); err != nil {
			return err
		}
		fmt.Printf("OK feed_script:   %s\n", cfg.FeedScript)
	}
	if cfg.ManageScript != "" {
		if _, err := policy.CompileManageFile(cfg.ManageScript); err != nil {
			return err
		}
		fmt.Printf("OK manage_script: %s\n", cfg.ManageScript)
	}
	if cfg.PeerScript != "" {
		if _, err := policy.CompilePeerRuleFile(cfg.PeerScript); err != nil {
			return err
		}
		fmt.Printf("OK peer_script:   %s\n", cfg.PeerScript)
	}
	fmt.Printf("OK config valid (%d feeds, %d hooks)\n", len(cfg.Feeds), len(cfg.Hooks))
	return nil
}

func cmdPlan(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: aniflow plan <feed|manage> [-c aniflow.toml]")
	}
	sub := args[0]
	cfg, _, err := parseConfigFlag("plan "+sub, args[1:])
	if err != nil {
		return err
	}

	switch sub {
	case "feed":
		return planFeed(cfg)
	case "manage":
		resp, err := unixRequest(cfg.SocketPath, http.MethodPost, "http://unix/api/plan/manage")
		if err != nil {
			return fmt.Errorf("connect daemon (%s): %w", cfg.SocketPath, err)
		}
		fmt.Println(string(resp))
		return nil
	default:
		return fmt.Errorf("unknown plan target %q (expected feed or manage)", sub)
	}
}

func planFeed(cfg *config.Config) error {
	if cfg.FeedScript == "" {
		return fmt.Errorf("feed_script is not configured")
	}
	prog, err := policy.CompileFeedFile(cfg.FeedScript)
	if err != nil {
		return err
	}
	fetcher, err := rss.NewFetcher(cfg.HTTPProxy, 30*time.Second)
	if err != nil {
		return err
	}

	var allItems []model.FeedItem
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for _, f := range cfg.Feeds {
		items, err := fetcher.Fetch(ctx, f.Name, f.URL)
		if err != nil {
			return err
		}
		allItems = append(allItems, items...)
	}

	diskTotal, diskFree, _ := bt.DiskUsage(cfg.DataDir)
	acts, err := prog.Eval(policy.FeedEnv{
		Items: allItems,
		Sys: model.SystemView{
			Now:               time.Now(),
			DiskTotal:         diskTotal,
			DiskFree:          diskFree,
			EffectiveDiskFree: diskFree,
		},
	})
	if err != nil {
		return err
	}

	fmt.Printf("Fetched %d RSS items -> planned %d action(s):\n", len(allItems), len(acts))
	for i, a := range acts {
		switch a.Kind {
		case model.ActionDownload:
			fmt.Printf("  [%d] DOWNLOAD  dir=%q  title=%q\n", i+1, a.Dir, a.Item.Title)
		case model.ActionNotify:
			fmt.Printf("  [%d] NOTIFY    key=%q level=%q msg=%q\n", i+1, a.DedupKey, a.Level, a.Message)
		default:
			fmt.Printf("  [%d] %s  target=%q reason=%q\n", i+1, a.Kind, a.HookName, a.Reason)
		}
	}
	return nil
}

func cmdStatus(args []string) error {
	cfg, _, err := parseConfigFlag("status", args)
	if err != nil {
		return err
	}
	body, err := unixRequest(cfg.SocketPath, http.MethodGet, "http://unix/api/status")
	if err != nil {
		return fmt.Errorf("connect daemon (%s): %w", cfg.SocketPath, err)
	}
	var st daemon.StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		return err
	}

	fmt.Printf("Disk Free: %.2f GiB (Effective: %.2f GiB) | Active DL: %d | Seeding: %d | Active Bans: %d\n\n",
		float64(st.System.DiskFree)/(1<<30),
		float64(st.System.EffectiveDiskFree)/(1<<30),
		st.System.ActiveDownloads,
		st.System.ActiveSeeding,
		len(st.Bans),
	)

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HASH\tSTATE\tPROG\tRATIO\tDL/s\tUL/s\tPEERS\tNAME")
	for _, t := range st.Torrents {
		short := t.InfoHash
		if len(short) > 8 {
			short = short[:8]
		}
		fmt.Fprintf(tw, "%s\t%s\t%.1f%%\t%.2f\t%.1fK\t%.1fK\t%d\t%s\n",
			short, t.State, t.Progress*100, t.Ratio,
			float64(t.Speed.Download10s)/1024, float64(t.Speed.Upload10s)/1024,
			t.Peers.Active, t.Name,
		)
	}
	return tw.Flush()
}

func cmdInspect(args []string) error {
	cfg, rest, err := parseConfigFlag("inspect", args)
	if err != nil {
		return err
	}
	url := "http://unix/api/inspect"
	if len(rest) > 0 {
		url += "?hash=" + rest[0]
	}
	body, err := unixRequest(cfg.SocketPath, http.MethodGet, url)
	if err != nil {
		return fmt.Errorf("connect daemon (%s): %w", cfg.SocketPath, err)
	}
	fmt.Println(string(body))
	return nil
}

func cmdHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	cfgPath := fs.String("c", config.DefaultConfigPath(), "path to config file")
	limit := fs.Int("n", 30, "number of entries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.StateDir, "aniflow.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	logs, err := st.ListActionLogs(context.Background(), *limit)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSOURCE\tACTION\tTARGET\tREASON")
	for _, l := range logs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			l.At.Format("2006-01-02 15:04:05"), l.Source, l.Action, l.Target, l.Reason)
	}
	return tw.Flush()
}

func unixRequest(sockPath, method, url string) ([]byte, error) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 10 * time.Second,
	}
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}
