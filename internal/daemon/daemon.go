package daemon

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anacrolix/torrent/metainfo"
	"github.com/yuioto/aniflow/internal/bt"
	"github.com/yuioto/aniflow/internal/config"
	"github.com/yuioto/aniflow/internal/hooks"
	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/internal/policy"
	"github.com/yuioto/aniflow/internal/rss"
	"github.com/yuioto/aniflow/internal/store"
	"github.com/yuioto/aniflow/internal/webdav"
	"github.com/yuioto/aniflow/pkg/guard"
)

// Daemon coordinates RSS polling, expr policy evaluation, anacrolix/torrent,
// pkg/guard anti-leeching, hooks, and local Unix socket API.
type Daemon struct {
	cfg      *config.Config
	store    *store.Store
	hooks    *hooks.Dispatcher
	fetcher  *rss.Fetcher
	guardEng *guard.Engine
	btEng    *bt.Engine

	policyMu   sync.RWMutex
	feedProg   *policy.FeedProgram
	manageProg *policy.ManageProgram

	inflightMu sync.Mutex
	inflight   map[string]struct{}
}

// New initializes all subsystems and restores persisted state & active torrents.
func New(ctx context.Context, cfg *config.Config) (*Daemon, error) {
	st, err := store.Open(filepath.Join(cfg.StateDir, "aniflow.db"))
	if err != nil {
		return nil, err
	}

	hookDisp, err := hooks.New(cfg.Hooks, cfg.HTTPProxy, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	fetcher, err := rss.NewFetcher(cfg.HTTPProxy, 30*time.Second)
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	d := &Daemon{
		cfg:      cfg,
		store:    st,
		hooks:    hookDisp,
		fetcher:  fetcher,
		inflight: make(map[string]struct{}),
	}

	if err := d.loadPolicies(); err != nil {
		_ = st.Close()
		return nil, err
	}

	// Build pkg/guard engine if enabled.
	if cfg.Guard.Enabled {
		var gOpts []guard.Option
		if cfg.Guard.BuiltinRules {
			gOpts = append(gOpts, guard.WithBuiltinRules())
		}
		if cfg.PeerScript != "" {
			pr, err := policy.CompilePeerRuleFile(cfg.PeerScript)
			if err != nil {
				_ = st.Close()
				return nil, err
			}
			gOpts = append(gOpts, guard.WithRule(pr))
		}
		gOpts = append(gOpts,
			guard.WithDryRun(cfg.Guard.DryRun),
			guard.WithOnBan(func(ev guard.BanEvent) {
				if !ev.DryRun {
					_ = st.SaveBan(context.Background(), ev.Record)
					_ = st.AppendActionLog(context.Background(), "guard", ev.Record.Rule, ev.Record.Prefix.String(), ev.Record.Reason, ev.Peer)
				}
				hookDisp.Emit(hooks.Event{
					Type:     "peer.banned",
					Level:    "info",
					DedupKey: "ban:" + ev.Record.Prefix.String(),
					Cooldown: time.Hour,
					Message:  fmt.Sprintf("Banned %s (%s): %s", ev.Record.Prefix, ev.Record.Rule, ev.Record.Reason),
					Data: map[string]any{
						"prefix":  ev.Record.Prefix.String(),
						"rule":    ev.Record.Rule,
						"reason":  ev.Record.Reason,
						"client":  ev.Peer.ClientName,
						"dry_run": ev.DryRun,
					},
				})
			}),
		)
		d.guardEng = guard.New(gOpts...)

		// Restore unexpired dynamic bans from SQLite.
		if bans, err := st.LoadActiveBans(ctx, time.Now()); err == nil && len(bans) > 0 {
			n := d.guardEng.ImportBans(bans)
			slog.Info("restored active bans", "count", n)
		}
		// Load static blocklist files.
		if err := d.loadStaticBlocklists(); err != nil {
			slog.Warn("failed loading static blocklists", "error", err)
		}
	}

	btEng, err := bt.NewEngine(cfg, d.guardEng)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	d.btEng = btEng

	// Restore active torrents from SQLite.
	if err := d.restoreTorrents(ctx); err != nil {
		btEng.Close()
		_ = st.Close()
		return nil, err
	}

	return d, nil
}

func (d *Daemon) loadPolicies() error {
	var fp *policy.FeedProgram
	var mp *policy.ManageProgram
	var err error
	if d.cfg.FeedScript != "" {
		fp, err = policy.CompileFeedFile(d.cfg.FeedScript)
		if err != nil {
			return err
		}
	}
	if d.cfg.ManageScript != "" {
		mp, err = policy.CompileManageFile(d.cfg.ManageScript)
		if err != nil {
			return err
		}
	}
	d.policyMu.Lock()
	d.feedProg = fp
	d.manageProg = mp
	d.policyMu.Unlock()
	return nil
}

func (d *Daemon) loadStaticBlocklists() error {
	if d.guardEng == nil || len(d.cfg.Guard.Blocklists) == 0 {
		return nil
	}
	var all []guard.IPRange
	for _, path := range d.cfg.Guard.Blocklists {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		ranges, parseErr := guard.ParseBlocklist(f)
		_ = f.Close()
		if parseErr != nil {
			return parseErr
		}
		all = append(all, ranges...)
	}
	d.guardEng.Blocklist().SetStatic(all, "blocklist-file")
	slog.Info("loaded static blocklists", "ranges", d.guardEng.Blocklist().StaticCount())
	return nil
}

func (d *Daemon) restoreTorrents(ctx context.Context) error {
	active, err := d.store.ListActiveTorrents(ctx)
	if err != nil {
		return fmt.Errorf("list active torrents: %w", err)
	}
	for _, rec := range active {
		if len(rec.MetaInfoBlob) == 0 {
			slog.Warn("skipping active torrent without metainfo_blob", "hash", rec.InfoHash, "name", rec.Name)
			continue
		}
		mi, err := metainfo.Load(bytes.NewReader(rec.MetaInfoBlob))
		if err != nil {
			slog.Error("corrupt metainfo_blob in db", "hash", rec.InfoHash, "error", err)
			continue
		}
		_, _, err = d.btEng.AddMetaInfo(mi, bt.AddParams{
			SaveDir:        rec.SaveDir,
			FeedName:       rec.FeedName,
			Tags:           rec.Tags,
			Parsed:         rec.Parsed,
			Facts:          rec.Facts,
			UploadedBase:   rec.UploadedBase,
			DownloadedBase: rec.DownloadedBase,
			AddedAt:        rec.AddedAt,
			CompletedAt:    rec.CompletedAt,
			LastActiveAt:   rec.LastActiveAt,
			Paused:         rec.State == model.StatePaused,
		})
		if err != nil {
			slog.Error("failed to restore torrent", "hash", rec.InfoHash, "name", rec.Name, "error", err)
			continue
		}
		slog.Info("restored torrent", "hash", rec.InfoHash, "name", rec.Name, "state", rec.State)
	}
	return nil
}

// Run starts all background loops and the local Unix socket API until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	d.hooks.Start(ctx)

	apiSrv, err := d.startAPIServer()
	if err != nil {
		return err
	}

	var davSrv *http.Server
	if d.cfg.WebDAV.Enabled {
		davSrv = webdav.NewServer(d.cfg.WebDAV.Listen, d.cfg.WebDAV.RootDir, d.cfg.WebDAV.Prefix)
		go func() {
			if err := davSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("webdav server failed", "listen", d.cfg.WebDAV.Listen, "error", err)
			}
		}()
		slog.Info("read-only webdav listening", "listen", d.cfg.WebDAV.Listen, "root", d.cfg.WebDAV.RootDir)
	}

	var wg sync.WaitGroup

	// Loop 1: 5s metrics sampler + pkg/guard peer inspection.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sampleInterval := 5 * time.Second
		if d.cfg.Guard.Enabled && d.cfg.Guard.Interval.Duration > 0 {
			sampleInterval = d.cfg.Guard.Interval.Duration
		}
		ticker := time.NewTicker(sampleInterval)
		defer ticker.Stop()
		sweepTick := 0
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				completed := d.btEng.Sample(now)
				for _, hash := range completed {
					d.onTorrentCompleted(ctx, hash)
				}
				if d.guardEng != nil {
					d.btEng.InspectPeers(ctx)
					sweepTick++
					if sweepTick%120 == 0 {
						d.guardEng.Sweep()
					}
				}
			}
		}
	}()

	// Loop 2: Manage policy & DB checkpoint loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(d.cfg.ManageInterval.Duration)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.runManageTick(ctx)
				d.checkpointAll(ctx)
			}
		}
	}()

	// Loop 3: Per-feed RSS polling loops.
	for _, feed := range d.cfg.Feeds {
		f := feed
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.pollFeed(ctx, f)
			ticker := time.NewTicker(f.Interval.Duration)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					d.pollFeed(ctx, f)
				}
			}
		}()
	}

	slog.Info("aniflow daemon started",
		"data_dir", d.cfg.DataDir,
		"state_dir", d.cfg.StateDir,
		"socket", d.cfg.SocketPath,
		"feeds", len(d.cfg.Feeds),
	)

	<-ctx.Done()
	slog.Info("shutting down aniflow daemon...")

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = apiSrv.Shutdown(shutCtx)
	if davSrv != nil {
		_ = davSrv.Shutdown(shutCtx)
	}
	cancel()

	wg.Wait()
	d.checkpointAll(context.Background())
	_ = d.store.PruneOldLogs(context.Background(), 30*24*time.Hour, time.Now())
	d.btEng.Close()
	d.hooks.Wait()
	_ = d.store.Close()
	_ = os.Remove(d.cfg.SocketPath)
	return nil
}

func (d *Daemon) buildSystemView(now time.Time, torrents []model.TorrentView) model.SystemView {
	diskTotal, diskFree, err := bt.DiskUsage(d.cfg.DataDir)
	if err != nil {
		slog.Warn("disk usage statfs failed", "error", err)
	}
	var committed, managed int64
	var activeDL, activeSeed int
	for _, t := range torrents {
		managed += t.TotalBytes
		if t.Downloading {
			activeDL++
			committed += t.MissingBytes
		} else if t.Seeding {
			activeSeed++
		}
	}
	effectiveFree := max(int64(0), diskFree-committed)
	var usedPct float64
	if diskTotal > 0 {
		usedPct = float64(diskTotal-diskFree) / float64(diskTotal) * 100
	}
	return model.SystemView{
		Now:               now,
		DiskTotal:         diskTotal,
		DiskFree:          diskFree,
		CommittedBytes:    committed,
		EffectiveDiskFree: effectiveFree,
		DiskUsedPercent:   usedPct,
		TotalManagedBytes: managed,
		ActiveDownloads:   activeDL,
		ActiveSeeding:     activeSeed,
	}
}

func (d *Daemon) pollFeed(ctx context.Context, feed config.FeedConfig) {
	d.policyMu.RLock()
	prog := d.feedProg
	d.policyMu.RUnlock()
	if prog == nil {
		return
	}

	items, err := d.fetcher.Fetch(ctx, feed.Name, feed.URL)
	if err != nil {
		slog.Error("fetch rss failed", "feed", feed.Name, "error", err)
		return
	}

	// Filter out items already downloaded or ignored under the current feed.expr hash.
	scriptHash := prog.Hash()
	unseen := make([]model.FeedItem, 0, len(items))
	for _, it := range items {
		seen, err := d.store.GetSeen(ctx, feed.Name, it.GUID)
		if err != nil {
			slog.Warn("check seen failed", "guid", it.GUID, "error", err)
			continue
		}
		if seen != nil {
			if seen.Decision == "downloaded" {
				continue
			}
			if seen.Decision == "ignored" && seen.ScriptHash == scriptHash {
				continue
			}
		}
		if it.InfoHash != "" {
			if existing, err := d.store.GetTorrent(ctx, it.InfoHash); err == nil && existing != nil {
				// Already active or tombstoned -> never re-download!
				_ = d.store.UpsertSeen(ctx, store.SeenItem{
					FeedName: feed.Name, GUID: it.GUID, InfoHash: it.InfoHash,
					Decision: "downloaded", ScriptHash: scriptHash, SeenAt: time.Now(),
				})
				continue
			}
		}
		unseen = append(unseen, it)
	}
	if len(unseen) == 0 {
		return
	}

	now := time.Now()
	torrents := d.btEng.Snapshot(now)
	history, _ := d.store.ListHistory(ctx)
	sysView := d.buildSystemView(now, torrents)

	actions, err := prog.Eval(policy.FeedEnv{
		Items:    unseen,
		Torrents: torrents,
		History:  history,
		Sys:      sysView,
	})
	if err != nil {
		slog.Error("eval feed.expr failed", "feed", feed.Name, "error", err)
		return
	}

	downloadedGUIDs := make(map[string]string)
	remainingFree := sysView.EffectiveDiskFree

	for _, act := range actions {
		switch act.Kind {
		case model.ActionDownload:
			if act.Item == nil {
				continue
			}
			// Hard disk floor guard against batch oversubscription.
			if d.cfg.MinFreeBytes > 0 && remainingFree-act.Item.Size < d.cfg.MinFreeBytes {
				slog.Warn("hard disk floor reached, skipping download",
					"title", act.Item.Title, "remaining_free", remainingFree, "min_free", d.cfg.MinFreeBytes)
				d.hooks.Emit(hooks.Event{
					Type:     "notify",
					Level:    "warn",
					DedupKey: "hard-disk-floor",
					Cooldown: 6 * time.Hour,
					Message:  fmt.Sprintf("Hard disk floor reached; blocked download: %s", act.Item.Title),
				})
				continue
			}
			hash, err := d.executeDownload(ctx, act)
			if err != nil {
				slog.Error("download action failed", "title", act.Item.Title, "error", err)
				continue
			}
			downloadedGUIDs[act.Item.GUID] = hash
			if act.Item.Size > 0 {
				remainingFree = max(int64(0), remainingFree-act.Item.Size)
			}
		case model.ActionNotify, model.ActionWebhook, model.ActionExec:
			d.emitHookAction(act)
		}
	}

	for _, it := range unseen {
		decision := "ignored"
		hash := it.InfoHash
		if h, ok := downloadedGUIDs[it.GUID]; ok {
			decision = "downloaded"
			hash = h
		}
		_ = d.store.UpsertSeen(ctx, store.SeenItem{
			FeedName:   feed.Name,
			GUID:       it.GUID,
			InfoHash:   hash,
			Decision:   decision,
			ScriptHash: scriptHash,
			SeenAt:     now,
		})
	}
}

func (d *Daemon) executeDownload(ctx context.Context, act model.Action) (string, error) {
	item := act.Item
	var (
		hash       string
		ownedFiles []string
		metaBlob   []byte
		state      = model.StateDownloading
	)

	if item.TorrentURL != "" {
		var err error
		metaBlob, err = d.downloadBytes(ctx, item.TorrentURL)
		if err != nil {
			return "", fmt.Errorf("fetch .torrent: %w", err)
		}
		mi, err := metainfo.Load(bytes.NewReader(metaBlob))
		if err != nil {
			return "", fmt.Errorf("parse .torrent: %w", err)
		}
		realHash := strings.ToLower(mi.HashInfoBytes().HexString())
		// Double-check against tombstone / existing torrent using real InfoHash.
		if existing, err := d.store.GetTorrent(ctx, realHash); err == nil && existing != nil {
			slog.Info("skipping already-known infohash", "hash", realHash, "state", existing.State)
			return realHash, nil
		}
		hash, ownedFiles, err = d.btEng.AddMetaInfo(mi, bt.AddParams{
			SaveDir:  act.Dir,
			FeedName: item.FeedName,
			Tags:     act.Tags,
			Parsed:   item.Parsed,
			Facts:    item.Facts,
			AddedAt:  time.Now(),
		})
		if err != nil {
			return "", err
		}
	} else if item.Magnet != "" {
		state = model.StateMeta
		var err error
		hash, err = d.btEng.AddMagnet(item.Magnet, bt.AddParams{
			SaveDir:  act.Dir,
			FeedName: item.FeedName,
			Tags:     act.Tags,
			Parsed:   item.Parsed,
			Facts:    item.Facts,
			AddedAt:  time.Now(),
		})
		if err != nil {
			return "", err
		}
	} else {
		return "", fmt.Errorf("item has neither torrent_url nor magnet")
	}

	saveDir := act.Dir
	if !filepath.IsAbs(saveDir) {
		saveDir = filepath.Join(d.cfg.DataDir, saveDir)
	}
	now := time.Now()
	if err := d.store.UpsertTorrent(ctx, store.TorrentRecord{
		InfoHash:     hash,
		Name:         item.Title,
		FeedName:     item.FeedName,
		State:        state,
		SaveDir:      saveDir,
		Tags:         act.Tags,
		Parsed:       item.Parsed,
		Facts:        item.Facts,
		OwnedFiles:   ownedFiles,
		MetaInfoBlob: metaBlob,
		AddedAt:      now,
		LastActiveAt: now,
	}); err != nil {
		return "", err
	}

	_ = d.store.AppendActionLog(ctx, "feed", string(model.ActionDownload), hash, act.Reason, map[string]any{
		"title": item.Title, "dir": saveDir, "feed": item.FeedName,
	})
	d.hooks.Emit(hooks.Event{
		Type:    "torrent.added",
		Message: fmt.Sprintf("Started download: %s", item.Title),
		Data:    map[string]any{"hash": hash, "title": item.Title, "dir": saveDir},
	})
	slog.Info("added torrent", "hash", hash, "title", item.Title, "dir", saveDir)
	return hash, nil
}

func (d *Daemon) downloadBytes(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "aniflow/0.1")
	resp, err := d.fetcher.HTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
}

func (d *Daemon) runManageTick(ctx context.Context) {
	d.policyMu.RLock()
	prog := d.manageProg
	d.policyMu.RUnlock()
	if prog == nil {
		return
	}

	now := time.Now()
	allTorrents := d.btEng.Snapshot(now)

	// Exclude in-flight torrents so slow operations never re-enter.
	d.inflightMu.Lock()
	torrents := make([]model.TorrentView, 0, len(allTorrents))
	for _, t := range allTorrents {
		if _, busy := d.inflight[t.InfoHash]; !busy {
			torrents = append(torrents, t)
		}
	}
	d.inflightMu.Unlock()

	sysView := d.buildSystemView(now, torrents)
	rawActions, err := prog.Eval(policy.ManageEnv{Torrents: torrents, Sys: sysView})
	if err != nil {
		slog.Error("eval manage.expr failed", "error", err)
		return
	}

	resolved := resolveActionConflicts(rawActions)

	// Circuit breaker: protect against a rule typo wiping the entire library.
	deleteCount := 0
	for _, a := range resolved {
		if a.Kind == model.ActionDelete {
			deleteCount++
		}
	}
	if d.cfg.MaxDeletesPerTick > 0 && deleteCount > d.cfg.MaxDeletesPerTick {
		msg := fmt.Sprintf("Safety circuit breaker: manage.expr planned %d deletions (limit %d); aborted", deleteCount, d.cfg.MaxDeletesPerTick)
		slog.Error(msg)
		d.hooks.Emit(hooks.Event{
			Type:     "system.error",
			Level:    "error",
			DedupKey: "delete-circuit-breaker",
			Cooldown: 30 * time.Minute,
			Message:  msg,
			Data:     map[string]any{"planned_deletes": deleteCount, "limit": d.cfg.MaxDeletesPerTick},
		})
		return
	}

	for _, act := range resolved {
		switch act.Kind {
		case model.ActionDrop, model.ActionDelete:
			d.executeRemove(ctx, act)
		case model.ActionPause:
			if d.btEng.Pause(act.InfoHash) {
				_ = d.store.AppendActionLog(ctx, "manage", "pause", act.InfoHash, act.Reason, nil)
			}
		case model.ActionResume:
			if d.btEng.Resume(act.InfoHash) {
				_ = d.store.AppendActionLog(ctx, "manage", "resume", act.InfoHash, act.Reason, nil)
			}
		case model.ActionNotify, model.ActionWebhook, model.ActionExec:
			d.emitHookAction(act)
		}
	}
}

func (d *Daemon) executeRemove(ctx context.Context, act model.Action) {
	hash := act.InfoHash
	d.inflightMu.Lock()
	if _, busy := d.inflight[hash]; busy {
		d.inflightMu.Unlock()
		return
	}
	d.inflight[hash] = struct{}{}
	d.inflightMu.Unlock()
	defer func() {
		d.inflightMu.Lock()
		delete(d.inflight, hash)
		d.inflightMu.Unlock()
	}()

	// Step 1: Drop from anacrolix/torrent to release file handles.
	saveDir, ownedFiles, ok := d.btEng.Drop(hash)
	if !ok {
		return
	}
	if len(ownedFiles) == 0 {
		if rec, err := d.store.GetTorrent(ctx, hash); err == nil && rec != nil {
			if saveDir == "" {
				saveDir = rec.SaveDir
			}
			ownedFiles = rec.OwnedFiles
		}
	}

	// Step 2: If ActionDelete, remove ONLY torrent-owned files safely inside data_dir.
	tombstone := model.StateDropped
	if act.Kind == model.ActionDelete {
		tombstone = model.StateDeleted
		if err := d.btEng.DeleteOwnedFiles(saveDir, ownedFiles); err != nil {
			slog.Error("failed deleting torrent files", "hash", hash, "error", err)
		}
	}

	// Step 3: Mark tombstone in SQLite (never erase row -> prevents RSS re-download loop).
	now := time.Now()
	if err := d.store.MarkTorrentTombstone(ctx, hash, tombstone, act.Reason, now); err != nil {
		slog.Error("failed marking torrent tombstone", "hash", hash, "error", err)
	}
	_ = d.store.AppendActionLog(ctx, "manage", string(act.Kind), hash, act.Reason, map[string]any{
		"files_count": len(ownedFiles),
	})
	d.hooks.Emit(hooks.Event{
		Type:    "torrent.deleted",
		Message: fmt.Sprintf("Applied %s on torrent %s: %s", act.Kind, hash[:min(8, len(hash))], act.Reason),
		Data:    map[string]any{"hash": hash, "action": string(act.Kind), "reason": act.Reason},
	})
	slog.Info("removed torrent", "hash", hash, "action", act.Kind, "reason", act.Reason)
}

func (d *Daemon) onTorrentCompleted(ctx context.Context, hash string) {
	views := d.btEng.Snapshot(time.Now())
	for _, v := range views {
		if v.InfoHash != hash {
			continue
		}
		files := make([]string, 0, len(v.Files))
		for _, f := range v.Files {
			files = append(files, f.Path)
		}
		_ = d.store.CheckpointTorrent(ctx, hash, v.State, v.Uploaded, v.Downloaded, v.CompletedAt, v.LastActiveAt, files)
		_ = d.store.AppendActionLog(ctx, "engine", "completed", hash, v.Name, nil)
		d.hooks.Emit(hooks.Event{
			Type:    "torrent.completed",
			Message: fmt.Sprintf("Download completed: %s", v.Name),
			Data:    map[string]any{"hash": hash, "name": v.Name, "dir": v.Dir, "size": v.TotalBytes},
		})
		slog.Info("torrent completed", "hash", hash, "name", v.Name)
		return
	}
}

func (d *Daemon) checkpointAll(ctx context.Context) {
	views := d.btEng.Snapshot(time.Now())
	for _, v := range views {
		files := make([]string, 0, len(v.Files))
		for _, f := range v.Files {
			files = append(files, f.Path)
		}
		if err := d.store.CheckpointTorrent(ctx, v.InfoHash, v.State, v.Uploaded, v.Downloaded, v.CompletedAt, v.LastActiveAt, files); err != nil {
			slog.Warn("checkpoint torrent failed", "hash", v.InfoHash, "error", err)
		}
	}
}

func (d *Daemon) emitHookAction(act model.Action) {
	evType := "notify"
	if act.Kind == model.ActionWebhook || act.Kind == model.ActionExec {
		evType = string(act.Kind)
	}
	d.hooks.Emit(hooks.Event{
		Type:     evType,
		Target:   act.HookName,
		Level:    act.Level,
		DedupKey: act.DedupKey,
		Message:  act.Message,
		Data:     act.Data,
		Cooldown: act.Cooldown,
	})
}

// resolveActionConflicts deduplicates torrent-targeted actions per InfoHash by priority
// (delete > drop > pause/resume > limit/tag) while keeping non-torrent actions (notify/webhook/exec).
func resolveActionConflicts(actions []model.Action) []model.Action {
	byHash := make(map[string]model.Action)
	var passthrough []model.Action

	for _, a := range actions {
		if a.InfoHash == "" {
			passthrough = append(passthrough, a)
			continue
		}
		if prev, exists := byHash[a.InfoHash]; !exists || a.Kind.Priority() > prev.Kind.Priority() {
			byHash[a.InfoHash] = a
		}
	}

	out := make([]model.Action, 0, len(byHash)+len(passthrough))
	hashes := make([]string, 0, len(byHash))
	for h := range byHash {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	for _, h := range hashes {
		out = append(out, byHash[h])
	}
	out = append(out, passthrough...)
	return out
}
