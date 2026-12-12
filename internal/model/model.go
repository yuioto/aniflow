package model

import "time"

// TorrentState tracks the persisted lifecycle of a managed torrent.
type TorrentState string

const (
	StateMeta        TorrentState = "meta"
	StateDownloading TorrentState = "downloading"
	StateSeeding     TorrentState = "seeding"
	StatePaused      TorrentState = "paused"
	StateDeleting    TorrentState = "deleting"
	StateDropped     TorrentState = "dropped" // tombstone: stopped seeding, files kept
	StateDeleted     TorrentState = "deleted" // tombstone: stopped seeding, files deleted
)

// IsTombstone reports whether the torrent is permanently retired (must not be re-downloaded).
func (s TorrentState) IsTombstone() bool {
	return s == StateDropped || s == StateDeleted
}

// IsActive reports whether the torrent should be loaded in the BitTorrent engine.
func (s TorrentState) IsActive() bool {
	return s == StateMeta || s == StateDownloading || s == StateSeeding || s == StatePaused
}

// ParsedAnime holds structured metadata extracted from an anime release title.
type ParsedAnime struct {
	Fansub     string
	Anime      string
	Episode    int
	EpisodeRaw string
	Version    int // 1 by default, 2 for v2 revisions, etc.
	Resolution string
	Codec      string
	IsBatch    bool
	Valid      bool
}

// BGMView holds cached Bangumi (bgm.tv) state attached by an async Enricher.
type BGMView struct {
	Matched        bool
	Synced         bool
	SyncedAt       time.Time
	SubjectID      int
	Status         string // "wish" | "collect" | "doing" | "on_hold" | "dropped"
	EpisodeWatched bool
}

// FeedItem is a normalized RSS entry passed into feed.expr.
type FeedItem struct {
	FeedName    string
	GUID        string
	Title       string
	Description string
	Link        string
	TorrentURL  string
	Magnet      string
	InfoHash    string
	Size        int64
	PublishedAt time.Time
	Parsed      ParsedAnime
	BGM         BGMView
	Facts       map[string]any
}

// HistoryItem is a compact record of previously managed torrents (including tombstones)
// exposed to feed.expr for cross-fansub / episode deduplication.
type HistoryItem struct {
	InfoHash    string
	Title       string
	FeedName    string
	State       TorrentState
	Parsed      ParsedAnime
	AddedAt     time.Time
	CompletedAt time.Time
	DeletedAt   time.Time
}

// SpeedStats holds rolling multi-window transfer rates in bytes/sec.
type SpeedStats struct {
	Download10s int64
	Upload10s   int64
	Download1m  int64
	Upload1m    int64
	Upload5m    int64
}

// PeerStats holds live BitTorrent peer and swarm metrics sampled from anacrolix/torrent.
type PeerStats struct {
	Total         int
	Active        int
	HalfOpen      int
	UnchokingMe   int
	InterestedIn  int
	SwarmSeeders  int
	SwarmLeechers int
}

// FileView describes a single file inside a torrent.
type FileView struct {
	Path           string
	Length         int64
	CompletedBytes int64
}

// TorrentView is the rich, real-time snapshot exposed to manage.expr and feed.expr.
type TorrentView struct {
	InfoHash string
	Name     string
	FeedName string
	Dir      string
	Tags     []string
	Parsed   ParsedAnime
	BGM      BGMView
	Facts    map[string]any

	State       TorrentState
	Downloading bool
	Seeding     bool
	Paused      bool

	AddedAt      time.Time
	CompletedAt  time.Time
	LastActiveAt time.Time
	Age          time.Duration
	SeedAge      time.Duration
	IdleAge      time.Duration

	TotalBytes     int64
	CompletedBytes int64
	MissingBytes   int64
	Progress       float64
	PiecesTotal    int
	PiecesComplete int
	PiecesPending  int

	Uploaded    int64
	Downloaded  int64
	Ratio       float64
	WastedBytes int64

	Speed SpeedStats
	Peers PeerStats
	Files []FileView
}

// SystemView exposes host disk, time, and aggregate queue metrics to expr scripts.
type SystemView struct {
	Now               time.Time
	DiskTotal         int64
	DiskFree          int64
	CommittedBytes    int64
	EffectiveDiskFree int64
	DiskUsedPercent   float64
	TotalManagedBytes int64
	ActiveDownloads   int
	ActiveSeeding     int
}

// ActionKind identifies a declarative action emitted by an expr policy script.
type ActionKind string

const (
	ActionDownload ActionKind = "download"
	ActionDrop     ActionKind = "drop"
	ActionDelete   ActionKind = "delete"
	ActionPause    ActionKind = "pause"
	ActionResume   ActionKind = "resume"
	ActionLimit    ActionKind = "limit"
	ActionTag      ActionKind = "tag"
	ActionNotify   ActionKind = "notify"
	ActionWebhook  ActionKind = "webhook"
	ActionExec     ActionKind = "exec"
)

// Priority returns conflict-resolution precedence for torrent-targeted actions.
// Higher value wins when multiple actions target the same InfoHash in one tick.
func (k ActionKind) Priority() int {
	switch k {
	case ActionDelete:
		return 100
	case ActionDrop:
		return 90
	case ActionPause, ActionResume:
		return 70
	case ActionLimit, ActionTag:
		return 50
	case ActionDownload:
		return 40
	default:
		return 10
	}
}

// Action is a pure declarative value returned by feed.expr or manage.expr.
type Action struct {
	Kind ActionKind

	// For download actions
	Item *FeedItem

	// For torrent actions
	InfoHash string
	Dir      string
	Tags     []string
	MaxDown  int64 // bytes/sec, 0 = unlimited, -1 = unchanged
	MaxUp    int64 // bytes/sec, 0 = unlimited, -1 = unchanged
	Reason   string

	// For notify / webhook / exec actions
	DedupKey string
	Message  string
	Level    string
	Cooldown time.Duration
	HookName string
	Data     map[string]any
}
