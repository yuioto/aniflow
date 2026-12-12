package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/pkg/guard"
	_ "modernc.org/sqlite"
)

// TorrentRecord represents the persisted state of a torrent in SQLite.
type TorrentRecord struct {
	InfoHash       string
	Name           string
	FeedName       string
	State          model.TorrentState
	SaveDir        string
	Tags           []string
	Parsed         model.ParsedAnime
	Facts          map[string]any
	OwnedFiles     []string
	MetaInfoBlob   []byte
	UploadedBase   int64
	DownloadedBase int64
	AddedAt        time.Time
	CompletedAt    time.Time
	LastActiveAt   time.Time
	DeletedAt      time.Time
	DeleteReason   string
}

// SeenItem records whether an RSS entry was already evaluated.
type SeenItem struct {
	FeedName   string
	GUID       string
	InfoHash   string
	Decision   string // "downloaded" | "ignored"
	ScriptHash string
	SeenAt     time.Time
}

// ActionLogEntry is an immutable audit record of a policy decision.
type ActionLogEntry struct {
	ID     int64
	At     time.Time
	Source string
	Action string
	Target string
	Reason string
	Detail string
}

// Store wraps a single low-memory SQLite database in WAL mode.
type Store struct {
	db *sql.DB
}

// Open opens (or initializes) the SQLite state database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir state dir: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// Single writer connection prevents SQLITE_BUSY contention on WAL.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA synchronous = NORMAL;`,
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA cache_size = -4000;`, // cap page cache at ~4 MiB for low-RAM VPS
		`PRAGMA foreign_keys = ON;`,
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS torrents (
	info_hash       TEXT PRIMARY KEY,
	name            TEXT NOT NULL,
	feed_name       TEXT NOT NULL DEFAULT '',
	state           TEXT NOT NULL,
	save_dir        TEXT NOT NULL DEFAULT '',
	tags_json       TEXT NOT NULL DEFAULT '[]',
	parsed_json     TEXT NOT NULL DEFAULT '{}',
	facts_json      TEXT NOT NULL DEFAULT '{}',
	files_json      TEXT NOT NULL DEFAULT '[]',
	metainfo_blob   BLOB,
	uploaded_base   INTEGER NOT NULL DEFAULT 0,
	downloaded_base INTEGER NOT NULL DEFAULT 0,
	added_at        INTEGER NOT NULL,
	completed_at    INTEGER NOT NULL DEFAULT 0,
	last_active_at  INTEGER NOT NULL DEFAULT 0,
	deleted_at      INTEGER NOT NULL DEFAULT 0,
	delete_reason   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_torrents_state ON torrents(state);

CREATE TABLE IF NOT EXISTS seen_items (
	feed_name   TEXT NOT NULL,
	guid        TEXT NOT NULL,
	info_hash   TEXT NOT NULL DEFAULT '',
	decision    TEXT NOT NULL,
	script_hash TEXT NOT NULL DEFAULT '',
	seen_at     INTEGER NOT NULL,
	PRIMARY KEY (feed_name, guid)
);

CREATE TABLE IF NOT EXISTS bans (
	prefix     TEXT PRIMARY KEY,
	rule       TEXT NOT NULL,
	reason     TEXT NOT NULL,
	banned_at  INTEGER NOT NULL,
	expires_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hook_cooldowns (
	dedup_key    TEXT PRIMARY KEY,
	last_sent_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS action_log (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	at          INTEGER NOT NULL,
	source      TEXT NOT NULL,
	action      TEXT NOT NULL,
	target      TEXT NOT NULL,
	reason      TEXT NOT NULL DEFAULT '',
	detail_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_action_log_at ON action_log(at);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return nil
}

func (s *Store) UpsertTorrent(ctx context.Context, rec TorrentRecord) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(rec.Tags))
	parsedJSON, _ := json.Marshal(rec.Parsed)
	factsJSON, _ := json.Marshal(nonNilMap(rec.Facts))
	filesJSON, _ := json.Marshal(nonNilSlice(rec.OwnedFiles))

	_, err := s.db.ExecContext(ctx, `
INSERT INTO torrents (
	info_hash, name, feed_name, state, save_dir, tags_json, parsed_json, facts_json, files_json,
	metainfo_blob, uploaded_base, downloaded_base, added_at, completed_at, last_active_at, deleted_at, delete_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(info_hash) DO UPDATE SET
	name = excluded.name,
	feed_name = excluded.feed_name,
	state = excluded.state,
	save_dir = excluded.save_dir,
	tags_json = excluded.tags_json,
	parsed_json = excluded.parsed_json,
	facts_json = excluded.facts_json,
	files_json = excluded.files_json,
	metainfo_blob = COALESCE(excluded.metainfo_blob, torrents.metainfo_blob),
	uploaded_base = excluded.uploaded_base,
	downloaded_base = excluded.downloaded_base,
	completed_at = excluded.completed_at,
	last_active_at = excluded.last_active_at,
	deleted_at = excluded.deleted_at,
	delete_reason = excluded.delete_reason
`,
		rec.InfoHash, rec.Name, rec.FeedName, string(rec.State), rec.SaveDir,
		string(tagsJSON), string(parsedJSON), string(factsJSON), string(filesJSON),
		rec.MetaInfoBlob, rec.UploadedBase, rec.DownloadedBase,
		toUnix(rec.AddedAt), toUnix(rec.CompletedAt), toUnix(rec.LastActiveAt), toUnix(rec.DeletedAt),
		rec.DeleteReason,
	)
	return err
}

func (s *Store) GetTorrent(ctx context.Context, infoHash string) (*TorrentRecord, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT info_hash, name, feed_name, state, save_dir, tags_json, parsed_json, facts_json, files_json,
       metainfo_blob, uploaded_base, downloaded_base, added_at, completed_at, last_active_at, deleted_at, delete_reason
FROM torrents WHERE info_hash = ?
`, infoHash)
	rec, err := scanTorrent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ListActiveTorrents(ctx context.Context) ([]TorrentRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT info_hash, name, feed_name, state, save_dir, tags_json, parsed_json, facts_json, files_json,
       metainfo_blob, uploaded_base, downloaded_base, added_at, completed_at, last_active_at, deleted_at, delete_reason
FROM torrents
WHERE state IN ('meta', 'downloading', 'seeding', 'paused')
ORDER BY added_at ASC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TorrentRecord
	for rows.Next() {
		rec, err := scanTorrent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) ListHistory(ctx context.Context) ([]model.HistoryItem, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT info_hash, name, feed_name, state, parsed_json, added_at, completed_at, deleted_at
FROM torrents
ORDER BY added_at DESC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.HistoryItem
	for rows.Next() {
		var (
			h                             model.HistoryItem
			stateStr, parsedJSON          string
			addedAt, completedAt, delAt   int64
		)
		if err := rows.Scan(&h.InfoHash, &h.Title, &h.FeedName, &stateStr, &parsedJSON, &addedAt, &completedAt, &delAt); err != nil {
			return nil, err
		}
		h.State = model.TorrentState(stateStr)
		_ = json.Unmarshal([]byte(parsedJSON), &h.Parsed)
		h.AddedAt = fromUnix(addedAt)
		h.CompletedAt = fromUnix(completedAt)
		h.DeletedAt = fromUnix(delAt)
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) CheckpointTorrent(ctx context.Context, infoHash string, state model.TorrentState, uploaded, downloaded int64, completedAt, lastActiveAt time.Time, ownedFiles []string) error {
	filesJSON, _ := json.Marshal(nonNilSlice(ownedFiles))
	_, err := s.db.ExecContext(ctx, `
UPDATE torrents
SET state = ?, uploaded_base = ?, downloaded_base = ?, completed_at = ?, last_active_at = ?,
    files_json = CASE WHEN ? != '[]' THEN ? ELSE files_json END
WHERE info_hash = ?
`, string(state), uploaded, downloaded, toUnix(completedAt), toUnix(lastActiveAt), string(filesJSON), string(filesJSON), infoHash)
	return err
}

// MarkTorrentTombstone retires a torrent as dropped/deleted and clears metainfo_blob to save disk space.
func (s *Store) MarkTorrentTombstone(ctx context.Context, infoHash string, state model.TorrentState, reason string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE torrents
SET state = ?, deleted_at = ?, delete_reason = ?, metainfo_blob = NULL
WHERE info_hash = ?
`, string(state), toUnix(at), reason, infoHash)
	return err
}

func (s *Store) MergeTorrentFacts(ctx context.Context, infoHash string, patch map[string]any) error {
	rec, err := s.GetTorrent(ctx, infoHash)
	if err != nil || rec == nil {
		return err
	}
	if rec.Facts == nil {
		rec.Facts = make(map[string]any)
	}
	for k, v := range patch {
		rec.Facts[k] = v
	}
	factsJSON, _ := json.Marshal(rec.Facts)
	_, err = s.db.ExecContext(ctx, `UPDATE torrents SET facts_json = ? WHERE info_hash = ?`, string(factsJSON), infoHash)
	return err
}

func (s *Store) GetSeen(ctx context.Context, feedName, guid string) (*SeenItem, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT feed_name, guid, info_hash, decision, script_hash, seen_at
FROM seen_items WHERE feed_name = ? AND guid = ?
`, feedName, guid)
	var (
		si     SeenItem
		seenAt int64
	)
	err := row.Scan(&si.FeedName, &si.GUID, &si.InfoHash, &si.Decision, &si.ScriptHash, &seenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	si.SeenAt = fromUnix(seenAt)
	return &si, nil
}

func (s *Store) UpsertSeen(ctx context.Context, si SeenItem) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO seen_items (feed_name, guid, info_hash, decision, script_hash, seen_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(feed_name, guid) DO UPDATE SET
	info_hash = excluded.info_hash,
	decision = excluded.decision,
	script_hash = excluded.script_hash,
	seen_at = excluded.seen_at
`, si.FeedName, si.GUID, si.InfoHash, si.Decision, si.ScriptHash, toUnix(si.SeenAt))
	return err
}

func (s *Store) SaveBan(ctx context.Context, rec guard.BanRecord) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO bans (prefix, rule, reason, banned_at, expires_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(prefix) DO UPDATE SET
	rule = excluded.rule,
	reason = excluded.reason,
	banned_at = excluded.banned_at,
	expires_at = excluded.expires_at
`, rec.Prefix.String(), rec.Rule, rec.Reason, toUnix(rec.BannedAt), toUnix(rec.ExpiresAt))
	return err
}

func (s *Store) LoadActiveBans(ctx context.Context, now time.Time) ([]guard.BanRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT prefix, rule, reason, banned_at, expires_at
FROM bans
WHERE expires_at = 0 OR expires_at > ?
`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []guard.BanRecord
	for rows.Next() {
		var (
			prefixStr, rule, reason string
			bannedAt, expiresAt     int64
		)
		if err := rows.Scan(&prefixStr, &rule, &reason, &bannedAt, &expiresAt); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(prefixStr)
		if err != nil {
			continue
		}
		out = append(out, guard.BanRecord{
			Prefix:    p,
			Rule:      rule,
			Reason:    reason,
			BannedAt:  fromUnix(bannedAt),
			ExpiresAt: fromUnix(expiresAt),
		})
	}
	return out, rows.Err()
}

// CheckAndTouchCooldown returns true if dedupKey is ready to fire (not in cooldown),
// and records now as its last_sent_at timestamp.
func (s *Store) CheckAndTouchCooldown(ctx context.Context, dedupKey string, cooldown time.Duration, now time.Time) (bool, error) {
	if dedupKey == "" || cooldown <= 0 {
		return true, nil
	}
	var lastUnix int64
	err := s.db.QueryRowContext(ctx, `SELECT last_sent_at FROM hook_cooldowns WHERE dedup_key = ?`, dedupKey).Scan(&lastUnix)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil && now.Sub(fromUnix(lastUnix)) < cooldown {
		return false, nil
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO hook_cooldowns (dedup_key, last_sent_at) VALUES (?, ?)
ON CONFLICT(dedup_key) DO UPDATE SET last_sent_at = excluded.last_sent_at
`, dedupKey, now.Unix())
	return err == nil, err
}

func (s *Store) AppendActionLog(ctx context.Context, source, action, target, reason string, detail any) error {
	b, _ := json.Marshal(detail)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO action_log (at, source, action, target, reason, detail_json)
VALUES (?, ?, ?, ?, ?, ?)
`, time.Now().Unix(), source, action, target, reason, string(b))
	return err
}

func (s *Store) ListActionLogs(ctx context.Context, limit int) ([]ActionLogEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, at, source, action, target, reason, detail_json
FROM action_log
ORDER BY id DESC
LIMIT ?
`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ActionLogEntry
	for rows.Next() {
		var (
			e      ActionLogEntry
			atUnix int64
		)
		if err := rows.Scan(&e.ID, &atUnix, &e.Source, &e.Action, &e.Target, &e.Reason, &e.Detail); err != nil {
			return nil, err
		}
		e.At = fromUnix(atUnix)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) PruneOldLogs(ctx context.Context, keep time.Duration, now time.Time) error {
	if keep <= 0 {
		keep = 30 * 24 * time.Hour
	}
	cutoff := now.Add(-keep).Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM action_log WHERE at < ?`, cutoff); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM bans WHERE expires_at > 0 AND expires_at < ?`, now.Unix())
	return err
}

type scanner interface {
	Scan(dest ...any) error
}

func scanTorrent(sc scanner) (TorrentRecord, error) {
	var (
		rec                                          TorrentRecord
		stateStr, tagsJ, parsedJ, factsJ, filesJ     string
		addedAt, completedAt, lastActiveAt, deletedAt int64
	)
	err := sc.Scan(
		&rec.InfoHash, &rec.Name, &rec.FeedName, &stateStr, &rec.SaveDir,
		&tagsJ, &parsedJ, &factsJ, &filesJ,
		&rec.MetaInfoBlob, &rec.UploadedBase, &rec.DownloadedBase,
		&addedAt, &completedAt, &lastActiveAt, &deletedAt, &rec.DeleteReason,
	)
	if err != nil {
		return TorrentRecord{}, err
	}
	rec.State = model.TorrentState(stateStr)
	_ = json.Unmarshal([]byte(tagsJ), &rec.Tags)
	_ = json.Unmarshal([]byte(parsedJ), &rec.Parsed)
	_ = json.Unmarshal([]byte(factsJ), &rec.Facts)
	_ = json.Unmarshal([]byte(filesJ), &rec.OwnedFiles)
	if rec.Facts == nil {
		rec.Facts = make(map[string]any)
	}
	rec.AddedAt = fromUnix(addedAt)
	rec.CompletedAt = fromUnix(completedAt)
	rec.LastActiveAt = fromUnix(lastActiveAt)
	rec.DeletedAt = fromUnix(deletedAt)
	return rec, nil
}

func toUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
