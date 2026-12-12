package bt

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anacrolix/torrent"
	"github.com/anacrolix/torrent/metainfo"
	pp "github.com/anacrolix/torrent/peer_protocol"
	"github.com/anacrolix/torrent/storage"
	"github.com/yuioto/aniflow/internal/config"
	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/pkg/guard"
	"golang.org/x/time/rate"
)

type speedSample struct {
	at   time.Time
	down int64
	up   int64
}

type peerMeta struct {
	connID      uint64
	connectedAt time.Time
	clientName  string
}

type managedTorrent struct {
	t              *torrent.Torrent
	storageCloser  storage.ClientImplCloser
	saveDir        string
	feedName       string
	tags           []string
	parsed         model.ParsedAnime
	facts          map[string]any
	uploadedBase   int64
	downloadedBase int64
	addedAt        time.Time
	completedAt    time.Time
	lastActiveAt   time.Time
	paused         bool

	// Rolling history of cumulative session bytes for 10s / 1m / 5m speed windows.
	samples []speedSample
}

// Engine wraps anacrolix/torrent with low-RAM defaults, multi-window speed sampling,
// safe torrent-scoped file deletion, and pkg/guard peer inspection.
type Engine struct {
	cfg           *config.Config
	client        *torrent.Client
	defaultStore  storage.ClientImplCloser
	pieceComp     storage.PieceCompletion
	guardEng      *guard.Engine
	nextConnID    atomic.Uint64

	peerMu sync.RWMutex
	peers  map[*torrent.PeerConn]*peerMeta

	mu       sync.RWMutex
	torrents map[string]*managedTorrent // keyed by lowercase hex infohash
}

func NewEngine(cfg *config.Config, guardEng *guard.Engine) (*Engine, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir data_dir: %w", err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir state_dir: %w", err)
	}

	pc, err := storage.NewBoltPieceCompletion(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("init bolt piece completion: %w", err)
	}
	defaultStore := storage.NewFileOpts(storage.NewFileClientOpts{
		ClientBaseDir:   cfg.DataDir,
		PieceCompletion: pc,
		DisableMmap:     true, // prevent page-cache OOM / SIGBUS on low-RAM VPS
		Logger:          slog.Default(),
	})

	e := &Engine{
		cfg:          cfg,
		defaultStore: defaultStore,
		pieceComp:    pc,
		guardEng:     guardEng,
		peers:        make(map[*torrent.PeerConn]*peerMeta),
		torrents:     make(map[string]*managedTorrent),
	}

	cc := torrent.NewDefaultClientConfig()
	cc.DataDir = cfg.DataDir
	cc.DefaultStorage = defaultStore
	cc.ListenPort = cfg.ListenPort
	cc.Seed = true
	cc.Bep20 = "-AF0100-"
	cc.ExtendedHandshakeClientVersion = "aniflow/0.1.0"
	cc.DropDuplicatePeerIds = true
	cc.DropMutuallyCompletePeers = true
	cc.PieceHashersPerTorrent = 1 // avoid CPU storm on 1-core VPS
	cc.EstablishedConnsPerTorrent = cfg.MaxConnsPerTorrent
	cc.HalfOpenConnsPerTorrent = cfg.MaxHalfOpenPerTorrent
	cc.Slogger = slog.Default()

	if cfg.GlobalMaxDownloadBytes > 0 {
		cc.DownloadRateLimiter = rate.NewLimiter(rate.Limit(cfg.GlobalMaxDownloadBytes), max(64*1024, int(cfg.GlobalMaxDownloadBytes)))
	}
	if cfg.GlobalMaxUploadBytes > 0 {
		cc.UploadRateLimiter = rate.NewLimiter(rate.Limit(cfg.GlobalMaxUploadBytes), max(64*1024, int(cfg.GlobalMaxUploadBytes)))
	}
	if strings.TrimSpace(cfg.BTProxy) != "" {
		u, err := url.Parse(cfg.BTProxy)
		if err != nil {
			_ = defaultStore.Close()
			return nil, fmt.Errorf("invalid bt_proxy: %w", err)
		}
		cc.HTTPProxy = http.ProxyURL(u)
	}
	if guardEng != nil {
		cc.IPBlocklist = newGuardRanger(guardEng.Blocklist())
	}

	cc.Callbacks.PeerConnAdded = append(cc.Callbacks.PeerConnAdded, func(conn *torrent.PeerConn) {
		e.peerMu.Lock()
		e.peers[conn] = &peerMeta{
			connID:      e.nextConnID.Add(1),
			connectedAt: time.Now(),
		}
		e.peerMu.Unlock()
	})
	cc.Callbacks.ReadExtendedHandshake = func(conn *torrent.PeerConn, msg *pp.ExtendedHandshakeMessage) {
		if msg == nil || msg.V == "" {
			return
		}
		e.peerMu.Lock()
		if m, ok := e.peers[conn]; ok {
			m.clientName = msg.V
		} else {
			e.peers[conn] = &peerMeta{
				connID:      e.nextConnID.Add(1),
				connectedAt: time.Now(),
				clientName:  msg.V,
			}
		}
		e.peerMu.Unlock()
	}
	cc.Callbacks.PeerConnClosed = func(conn *torrent.PeerConn) {
		e.peerMu.Lock()
		delete(e.peers, conn)
		e.peerMu.Unlock()
	}

	client, err := torrent.NewClient(cc)
	if err != nil {
		_ = defaultStore.Close()
		return nil, fmt.Errorf("new anacrolix torrent client: %w", err)
	}
	e.client = client
	return e, nil
}

// Close shuts down the BitTorrent client and storage cleanly.
func (e *Engine) Close() {
	if e.client != nil {
		e.client.Close()
	}
	e.mu.Lock()
	for _, mt := range e.torrents {
		if mt.storageCloser != nil {
			_ = mt.storageCloser.Close()
		}
	}
	e.mu.Unlock()
	if e.defaultStore != nil {
		_ = e.defaultStore.Close()
	}
}

// AddParams specifies initial metadata when loading a torrent into the engine.
type AddParams struct {
	SaveDir        string
	FeedName       string
	Tags           []string
	Parsed         model.ParsedAnime
	Facts          map[string]any
	UploadedBase   int64
	DownloadedBase int64
	AddedAt        time.Time
	CompletedAt    time.Time
	LastActiveAt   time.Time
	Paused         bool
}

// AddMetaInfo loads a parsed .torrent MetaInfo into the engine under saveDir.
func (e *Engine) AddMetaInfo(mi *metainfo.MetaInfo, p AddParams) (string, []string, error) {
	saveDir, err := e.resolveSafeSaveDir(p.SaveDir)
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(saveDir, 0o755); err != nil {
		return "", nil, fmt.Errorf("mkdir save_dir: %w", err)
	}

	spec, err := torrent.TorrentSpecFromMetaInfoErr(mi)
	if err != nil {
		return "", nil, fmt.Errorf("spec from metainfo: %w", err)
	}
	var customStore storage.ClientImplCloser
	if saveDir != e.cfg.DataDir {
		customStore = storage.NewFileOpts(storage.NewFileClientOpts{
			ClientBaseDir:   saveDir,
			PieceCompletion: e.pieceComp,
			DisableMmap:     true,
			Logger:          slog.Default(),
		})
		spec.Storage = customStore
	}

	t, _, err := e.client.AddTorrentSpec(spec)
	if err != nil {
		if customStore != nil {
			_ = customStore.Close()
		}
		return "", nil, fmt.Errorf("add torrent spec: %w", err)
	}

	hash := strings.ToLower(t.InfoHash().HexString())
	if p.Paused {
		t.DisallowDataDownload()
		t.DisallowDataUpload()
	} else {
		t.DownloadAll()
	}

	var ownedFiles []string
	if info := t.Info(); info != nil {
		for _, f := range t.Files() {
			ownedFiles = append(ownedFiles, f.Path())
		}
	}

	now := time.Now()
	if p.AddedAt.IsZero() {
		p.AddedAt = now
	}
	if p.LastActiveAt.IsZero() {
		p.LastActiveAt = now
	}
	if p.Facts == nil {
		p.Facts = make(map[string]any)
	}

	e.mu.Lock()
	e.torrents[hash] = &managedTorrent{
		t:              t,
		storageCloser:  customStore,
		saveDir:        saveDir,
		feedName:       p.FeedName,
		tags:           append([]string(nil), p.Tags...),
		parsed:         p.Parsed,
		facts:          p.Facts,
		uploadedBase:   p.UploadedBase,
		downloadedBase: p.DownloadedBase,
		addedAt:        p.AddedAt,
		completedAt:    p.CompletedAt,
		lastActiveAt:   p.LastActiveAt,
		paused:         p.Paused,
	}
	e.mu.Unlock()

	return hash, ownedFiles, nil
}

// AddMagnet adds a magnet URI into the engine (metadata fetched asynchronously).
func (e *Engine) AddMagnet(magnet string, p AddParams) (string, error) {
	saveDir, err := e.resolveSafeSaveDir(p.SaveDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(saveDir, 0o755); err != nil {
		return "", err
	}
	spec, err := torrent.TorrentSpecFromMagnetUri(magnet)
	if err != nil {
		return "", err
	}
	var customStore storage.ClientImplCloser
	if saveDir != e.cfg.DataDir {
		customStore = storage.NewFileOpts(storage.NewFileClientOpts{
			ClientBaseDir:   saveDir,
			PieceCompletion: e.pieceComp,
			DisableMmap:     true,
			Logger:          slog.Default(),
		})
		spec.Storage = customStore
	}
	t, _, err := e.client.AddTorrentSpec(spec)
	if err != nil {
		if customStore != nil {
			_ = customStore.Close()
		}
		return "", err
	}
	hash := strings.ToLower(t.InfoHash().HexString())
	go func() {
		<-t.GotInfo()
		e.mu.RLock()
		mt, ok := e.torrents[hash]
		paused := ok && mt.paused
		e.mu.RUnlock()
		if !paused {
			t.DownloadAll()
		}
	}()

	now := time.Now()
	if p.AddedAt.IsZero() {
		p.AddedAt = now
	}
	if p.LastActiveAt.IsZero() {
		p.LastActiveAt = now
	}
	if p.Facts == nil {
		p.Facts = make(map[string]any)
	}

	e.mu.Lock()
	e.torrents[hash] = &managedTorrent{
		t:              t,
		storageCloser:  customStore,
		saveDir:        saveDir,
		feedName:       p.FeedName,
		tags:           append([]string(nil), p.Tags...),
		parsed:         p.Parsed,
		facts:          p.Facts,
		uploadedBase:   p.UploadedBase,
		downloadedBase: p.DownloadedBase,
		addedAt:        p.AddedAt,
		completedAt:    p.CompletedAt,
		lastActiveAt:   p.LastActiveAt,
		paused:         p.Paused,
	}
	e.mu.Unlock()
	return hash, nil
}

// Drop removes a torrent from the BitTorrent client without deleting files on disk.
// Returns the torrent's saveDir and owned file list so callers can optionally delete them safely.
func (e *Engine) Drop(infoHash string) (saveDir string, ownedFiles []string, ok bool) {
	e.mu.Lock()
	mt, exists := e.torrents[infoHash]
	if !exists {
		e.mu.Unlock()
		return "", nil, false
	}
	delete(e.torrents, infoHash)
	e.mu.Unlock()

	if mt.t.Info() != nil {
		for _, f := range mt.t.Files() {
			ownedFiles = append(ownedFiles, f.Path())
		}
	}
	saveDir = mt.saveDir
	mt.t.Drop()
	if mt.storageCloser != nil {
		_ = mt.storageCloser.Close()
	}
	return saveDir, ownedFiles, true
}

// Pause pauses a torrent if not already paused. Returns true if state changed.
func (e *Engine) Pause(infoHash string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	mt, ok := e.torrents[infoHash]
	if !ok || mt.paused {
		return false
	}
	mt.paused = true
	mt.t.DisallowDataDownload()
	mt.t.DisallowDataUpload()
	return true
}

// Resume resumes a paused torrent. Returns true if state changed.
func (e *Engine) Resume(infoHash string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	mt, ok := e.torrents[infoHash]
	if !ok || !mt.paused {
		return false
	}
	mt.paused = false
	mt.t.AllowDataDownload()
	mt.t.AllowDataUpload()
	if mt.t.Info() != nil {
		mt.t.DownloadAll()
	}
	return true
}

// UpdateFacts merges external facts into an active torrent's live snapshot.
func (e *Engine) UpdateFacts(infoHash string, patch map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	mt, ok := e.torrents[infoHash]
	if !ok {
		return
	}
	if mt.facts == nil {
		mt.facts = make(map[string]any)
	}
	for k, v := range patch {
		mt.facts[k] = v
	}
}

// Sample updates multi-window rolling speeds and detects newly completed torrents.
// Returns infoHashes that just transitioned to completed on this sample.
func (e *Engine) Sample(now time.Time) (newlyCompleted []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	const maxWindow = 6 * time.Minute
	for hash, mt := range e.torrents {
		st := mt.t.Stats()
		curDown := st.BytesReadUsefulData.Int64()
		curUp := st.BytesWrittenData.Int64()

		if n := len(mt.samples); n > 0 {
			prev := mt.samples[n-1]
			if curDown > prev.down || curUp > prev.up {
				mt.lastActiveAt = now
			}
		}
		mt.samples = append(mt.samples, speedSample{at: now, down: curDown, up: curUp})
		// Trim samples older than 6 minutes.
		cut := 0
		for cut < len(mt.samples) && now.Sub(mt.samples[cut].at) > maxWindow {
			cut++
		}
		if cut > 0 {
			mt.samples = append([]speedSample(nil), mt.samples[cut:]...)
		}

		if mt.completedAt.IsZero() && mt.t.Info() != nil && mt.t.Length() > 0 && mt.t.BytesMissing() == 0 {
			mt.completedAt = now
			newlyCompleted = append(newlyCompleted, hash)
		}
	}
	return newlyCompleted
}

// Snapshot returns rich model.TorrentViews for all currently loaded torrents.
func (e *Engine) Snapshot(now time.Time) []model.TorrentView {
	e.mu.RLock()
	defer e.mu.RUnlock()

	views := make([]model.TorrentView, 0, len(e.torrents))
	for hash, mt := range e.torrents {
		views = append(views, buildTorrentView(hash, mt, now))
	}
	return views
}

// InspectPeers collects live PeerConn samples across all torrents, runs guardEng,
// and closes connections marked as banned.
func (e *Engine) InspectPeers(ctx context.Context) guard.InspectResult {
	if e.guardEng == nil {
		return guard.InspectResult{}
	}

	type connEntry struct {
		pc     *torrent.PeerConn
		sample guard.PeerSample
	}

	e.mu.RLock()
	torrents := make([]*torrent.Torrent, 0, len(e.torrents))
	for _, mt := range e.torrents {
		torrents = append(torrents, mt.t)
	}
	e.mu.RUnlock()

	var entries []connEntry
	var samples []guard.PeerSample

	for _, t := range torrents {
		hash := strings.ToLower(t.InfoHash().HexString())
		var tSize, pieceLen int64
		numPieces := 0
		if info := t.Info(); info != nil {
			tSize = info.TotalLength()
			pieceLen = info.PieceLength
			numPieces = t.NumPieces()
		}

		for _, pc := range t.PeerConns() {
			addr, ok := parsePeerAddr(pc.RemoteAddr)
			if !ok {
				continue
			}
			e.peerMu.RLock()
			meta := e.peers[pc]
			e.peerMu.RUnlock()
			var (
				connID      uint64
				connectedAt time.Time
				clientName  string
			)
			if meta != nil {
				connID = meta.connID
				connectedAt = meta.connectedAt
				clientName = meta.clientName
			} else {
				connID = e.nextConnID.Add(1)
				connectedAt = time.Now()
			}

			ps := pc.Stats()
			var progress float64
			isSeed := false
			if numPieces > 0 {
				progress = float64(ps.RemotePieceCount) / float64(numPieces)
				if progress >= 1.0 {
					progress = 1.0
					isSeed = true
				}
			}

			sample := guard.PeerSample{
				ConnID:      connID,
				InfoHash:    hash,
				Addr:        addr,
				PeerID:      string(pc.PeerID[:]),
				ClientName:  clientName,
				Progress:    progress,
				IsSeed:      isSeed,
				Uploaded:    ps.BytesWrittenData.Int64(),
				Downloaded:  ps.BytesReadData.Int64(),
				UploadSpeed: int64(ps.LastWriteUploadRate),
				TorrentSize: tSize,
				PieceLength: pieceLen,
				ConnectedAt: connectedAt,
			}
			entries = append(entries, connEntry{pc: pc, sample: sample})
			samples = append(samples, sample)
		}
	}

	res := e.guardEng.Inspect(ctx, samples)
	for _, ent := range entries {
		if ev, banned := res.BannedConnIDs[ent.sample.ConnID]; banned {
			slog.Info("closing banned peer",
				"ip", ent.sample.Addr.String(),
				"client", ent.sample.ClientName,
				"rule", ev.Record.Rule,
				"reason", ev.Record.Reason,
			)
			_ = ent.pc.Close()
		}
	}
	return res
}

// DeleteOwnedFiles safely deletes ONLY the files belonging to a torrent under dataDir,
// preventing data loss when multiple single-file torrents share the same anime directory.
func (e *Engine) DeleteOwnedFiles(saveDir string, ownedFiles []string) error {
	if saveDir == "" || len(ownedFiles) == 0 {
		return nil
	}
	absDataDir, err := filepath.Abs(e.cfg.DataDir)
	if err != nil {
		return err
	}
	absSaveDir, err := filepath.Abs(saveDir)
	if err != nil {
		return err
	}
	if !isWithin(absDataDir, absSaveDir) {
		return fmt.Errorf("refusing to delete outside data_dir: %s", absSaveDir)
	}

	dirsToPrune := make(map[string]struct{})
	for _, relFile := range ownedFiles {
		cleanRel := filepath.Clean(relFile)
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
			continue
		}
		fullPath := filepath.Join(absSaveDir, cleanRel)
		if !isWithin(absDataDir, fullPath) {
			return fmt.Errorf("path traversal blocked: %s", fullPath)
		}
		if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", fullPath, err)
		}
		// Record parent directories up to absDataDir for safe empty-dir pruning.
		for dir := filepath.Dir(fullPath); dir != absDataDir && isWithin(absDataDir, dir); dir = filepath.Dir(dir) {
			dirsToPrune[dir] = struct{}{}
		}
	}

	// Prune only empty directories (os.Remove fails safely on non-empty dirs).
	for dir := range dirsToPrune {
		_ = os.Remove(dir)
	}
	return nil
}

func (e *Engine) resolveSafeSaveDir(subDir string) (string, error) {
	absDataDir, err := filepath.Abs(e.cfg.DataDir)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(subDir) == "" {
		return absDataDir, nil
	}
	target := subDir
	if !filepath.IsAbs(target) {
		target = filepath.Join(absDataDir, target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if !isWithin(absDataDir, absTarget) {
		return "", fmt.Errorf("save_dir %q escapes data_dir %q", subDir, absDataDir)
	}
	return absTarget, nil
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func buildTorrentView(hash string, mt *managedTorrent, now time.Time) model.TorrentView {
	t := mt.t
	st := t.Stats()
	hasInfo := t.Info() != nil

	var totalBytes, completedBytes, missingBytes int64
	var piecesTotal int
	var files []model.FileView
	if hasInfo {
		totalBytes = t.Length()
		completedBytes = t.BytesCompleted()
		missingBytes = t.BytesMissing()
		piecesTotal = t.NumPieces()
		for _, f := range t.Files() {
			files = append(files, model.FileView{
				Path:           f.Path(),
				Length:         f.Length(),
				CompletedBytes: f.BytesCompleted(),
			})
		}
	}

	var progress float64
	if totalBytes > 0 {
		progress = float64(completedBytes) / float64(totalBytes)
	}

	uploaded := mt.uploadedBase + st.BytesWrittenData.Int64()
	downloaded := mt.downloadedBase + st.BytesReadUsefulData.Int64()
	var ratio float64
	if totalBytes > 0 {
		ratio = float64(uploaded) / float64(totalBytes)
	} else if downloaded > 0 {
		ratio = float64(uploaded) / float64(downloaded)
	}

	state := model.StateMeta
	if mt.paused {
		state = model.StatePaused
	} else if hasInfo {
		if missingBytes == 0 && totalBytes > 0 {
			state = model.StateSeeding
		} else {
			state = model.StateDownloading
		}
	}

	var seedAge time.Duration
	if !mt.completedAt.IsZero() && now.After(mt.completedAt) {
		seedAge = now.Sub(mt.completedAt)
	}

	name := t.Name()
	if name == "" {
		name = hash
	}

	factsCopy := make(map[string]any, len(mt.facts))
	for k, v := range mt.facts {
		factsCopy[k] = v
	}

	return model.TorrentView{
		InfoHash:       hash,
		Name:           name,
		FeedName:       mt.feedName,
		Dir:            mt.saveDir,
		Tags:           append([]string(nil), mt.tags...),
		Parsed:         mt.parsed,
		Facts:          factsCopy,
		State:          state,
		Downloading:    state == model.StateDownloading,
		Seeding:        state == model.StateSeeding,
		Paused:         state == model.StatePaused,
		AddedAt:        mt.addedAt,
		CompletedAt:    mt.completedAt,
		LastActiveAt:   mt.lastActiveAt,
		Age:            max(0, now.Sub(mt.addedAt)),
		SeedAge:        seedAge,
		IdleAge:        max(0, now.Sub(mt.lastActiveAt)),
		TotalBytes:     totalBytes,
		CompletedBytes: completedBytes,
		MissingBytes:   missingBytes,
		Progress:       progress,
		PiecesTotal:    piecesTotal,
		PiecesComplete: st.PiecesComplete,
		PiecesPending:  st.PiecesQueuedForHash + st.PiecesHashing,
		Uploaded:       uploaded,
		Downloaded:     downloaded,
		Ratio:          ratio,
		WastedBytes:    st.ChunksReadWasted.Int64() * 16384,
		Speed: model.SpeedStats{
			Download10s: calcRate(mt.samples, now, 10*time.Second, true),
			Upload10s:   calcRate(mt.samples, now, 10*time.Second, false),
			Download1m:  calcRate(mt.samples, now, time.Minute, true),
			Upload1m:    calcRate(mt.samples, now, time.Minute, false),
			Upload5m:    calcRate(mt.samples, now, 5*time.Minute, false),
		},
		Peers: model.PeerStats{
			Total:        st.TotalPeers,
			Active:       st.ActivePeers,
			HalfOpen:     st.HalfOpenPeers,
			SwarmSeeders: st.ConnectedSeeders,
		},
		Files: files,
	}
}

func calcRate(samples []speedSample, now time.Time, window time.Duration, download bool) int64 {
	if len(samples) < 2 {
		return 0
	}
	latest := samples[len(samples)-1]
	cutoff := now.Add(-window)
	ref := samples[0]
	for i := len(samples) - 2; i >= 0; i-- {
		ref = samples[i]
		if !ref.at.After(cutoff) {
			break
		}
	}
	dt := latest.at.Sub(ref.at).Seconds()
	if dt <= 0.1 {
		return 0
	}
	var delta int64
	if download {
		delta = latest.down - ref.down
	} else {
		delta = latest.up - ref.up
	}
	if delta <= 0 {
		return 0
	}
	return int64(float64(delta) / dt)
}

func parsePeerAddr(ra torrent.PeerRemoteAddr) (netip.Addr, bool) {
	if ra == nil {
		return netip.Addr{}, false
	}
	s := ra.String()
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}
