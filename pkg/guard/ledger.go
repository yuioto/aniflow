package guard

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultLedgerCapacity = 10_000
	defaultLedgerTTL      = 2 * time.Hour
	progressRegressMargin = 0.05
)

type ledgerKey struct {
	addr     netip.Addr
	infoHash string
}

type connTrack struct {
	firstSeen      time.Time
	lastSeen       time.Time
	lastUploaded   int64
	lastDownloaded int64
}

type ledgerEntry struct {
	key             ledgerKey
	elem            *list.Element
	uploadedTotal   int64
	downloadedTotal int64
	maxProgress     float64
	reconnectCount  int
	lastConnID      uint64
	lastSeen        time.Time
	conns           map[uint64]*connTrack
}

// Ledger tracks cross-reconnect peer behavior with bounded LRU memory usage.
// It computes per-connection upload/download deltas (via ConnID) so repeated
// ticks for the same connection never double-count cumulative stats.
type Ledger struct {
	mu       sync.Mutex
	capacity int
	ttl      time.Duration
	entries  map[ledgerKey]*ledgerEntry
	lru      *list.List // front = most recently used
}

// NewLedger creates a bounded cross-reconnect peer ledger.
func NewLedger(capacity int, ttl time.Duration) *Ledger {
	if capacity <= 0 {
		capacity = defaultLedgerCapacity
	}
	if ttl <= 0 {
		ttl = defaultLedgerTTL
	}
	return &Ledger{
		capacity: capacity,
		ttl:      ttl,
		entries:  make(map[ledgerKey]*ledgerEntry),
		lru:      list.New(),
	}
}

// Update ingests a batch of peer samples at timestamp now and returns enriched PeerViews.
func (l *Ledger) Update(samples []PeerSample, now time.Time) []PeerView {
	l.mu.Lock()
	defer l.mu.Unlock()

	type subnetKey struct {
		infoHash string
		subnet   netip.Prefix
	}
	subnetTotal := make(map[subnetKey]int, len(samples))
	subnetLow := make(map[subnetKey]int, len(samples))

	views := make([]PeerView, 0, len(samples))

	for _, s := range samples {
		addr := s.Addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		subnet := DefaultSubnetPrefix(addr)
		sk := subnetKey{infoHash: s.InfoHash, subnet: subnet}
		subnetTotal[sk]++
		if !s.IsSeed && s.Progress < 0.05 {
			subnetLow[sk]++
		}

		key := ledgerKey{addr: addr, infoHash: s.InfoHash}
		ent := l.getOrCreateLocked(key, now)

		ct, seenConn := ent.conns[s.ConnID]
		var uploadDelta, downloadDelta int64
		var dt time.Duration

		if !seenConn {
			firstSeen := s.ConnectedAt
			if firstSeen.IsZero() {
				firstSeen = now
			}
			ct = &connTrack{
				firstSeen:      firstSeen,
				lastSeen:       now,
				lastUploaded:   max(0, s.Uploaded),
				lastDownloaded: max(0, s.Downloaded),
			}
			ent.conns[s.ConnID] = ct
			uploadDelta = ct.lastUploaded
			downloadDelta = ct.lastDownloaded
			if ent.lastConnID != 0 && ent.lastConnID != s.ConnID {
				ent.reconnectCount++
			}
			ent.lastConnID = s.ConnID
		} else {
			dt = now.Sub(ct.lastSeen)
			if s.Uploaded > ct.lastUploaded {
				uploadDelta = s.Uploaded - ct.lastUploaded
			}
			if s.Downloaded > ct.lastDownloaded {
				downloadDelta = s.Downloaded - ct.lastDownloaded
			}
			ct.lastUploaded = max(ct.lastUploaded, s.Uploaded)
			ct.lastDownloaded = max(ct.lastDownloaded, s.Downloaded)
			ct.lastSeen = now
		}

		ent.uploadedTotal += uploadDelta
		ent.downloadedTotal += downloadDelta
		ent.lastSeen = now

		regressed := false
		if !s.IsSeed && ent.maxProgress >= progressRegressMargin && s.Progress < ent.maxProgress-progressRegressMargin {
			regressed = true
		}
		if s.IsSeed {
			ent.maxProgress = 1.0
		} else if s.Progress > ent.maxProgress {
			ent.maxProgress = s.Progress
		}

		speed := s.UploadSpeed
		if speed <= 0 && dt > 0 && uploadDelta > 0 {
			speed = int64(float64(uploadDelta) / dt.Seconds())
		}

		connAge := now.Sub(ct.firstSeen)
		if connAge < 0 {
			connAge = 0
		}

		views = append(views, PeerView{
			ConnID:                s.ConnID,
			InfoHash:              s.InfoHash,
			Addr:                  addr,
			IP:                    addr.String(),
			Subnet:                subnet.String(),
			PeerID:                s.PeerID,
			ClientName:            s.ClientName,
			Progress:              s.Progress,
			IsSeed:                s.IsSeed,
			TorrentSize:           s.TorrentSize,
			PieceLength:           s.PieceLength,
			ConnAge:               connAge,
			UploadedSession:       s.Uploaded,
			DownloadedSession:     s.Downloaded,
			UploadSpeed:           speed,
			UploadedTotalToIP:     ent.uploadedTotal,
			DownloadedTotalFromIP: ent.downloadedTotal,
			MaxProgress:           ent.maxProgress,
			ProgressRegressed:     regressed,
			ReconnectCount:        ent.reconnectCount,
		})
	}

	// Fill per-subnet counts in second pass.
	for i := range views {
		sk := subnetKey{infoHash: views[i].InfoHash, subnet: DefaultSubnetPrefix(views[i].Addr)}
		views[i].SameSubnetPeers = subnetTotal[sk]
		views[i].SameSubnetLowProgressPeers = subnetLow[sk]
	}

	return views
}

// Sweep evicts expired entries and stale connection trackers.
func (l *Ledger) Sweep(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	removed := 0
	for elem := l.lru.Back(); elem != nil; {
		prev := elem.Prev()
		ent := elem.Value.(*ledgerEntry)
		if now.Sub(ent.lastSeen) >= l.ttl {
			l.lru.Remove(elem)
			delete(l.entries, ent.key)
			removed++
		} else {
			for cid, ct := range ent.conns {
				if now.Sub(ct.lastSeen) >= l.ttl/2 {
					delete(ent.conns, cid)
				}
			}
		}
		elem = prev
	}
	return removed
}

// Len returns the number of tracked (IP, InfoHash) pairs.
func (l *Ledger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *Ledger) getOrCreateLocked(key ledgerKey, now time.Time) *ledgerEntry {
	if ent, ok := l.entries[key]; ok {
		l.lru.MoveToFront(ent.elem)
		return ent
	}
	ent := &ledgerEntry{
		key:      key,
		lastSeen: now,
		conns:    make(map[uint64]*connTrack, 2),
	}
	ent.elem = l.lru.PushFront(ent)
	l.entries[key] = ent

	for len(l.entries) > l.capacity {
		back := l.lru.Back()
		if back == nil {
			break
		}
		victim := back.Value.(*ledgerEntry)
		l.lru.Remove(back)
		delete(l.entries, victim.key)
	}
	return ent
}
