package guard

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// IPRange represents an inclusive [Start, End] IP address range.
type IPRange struct {
	Start netip.Addr
	End   netip.Addr
}

type v4Range struct {
	start uint32
	end   uint32
}

type v6Range struct {
	start [16]byte
	end   [16]byte
}

type staticTable struct {
	source string
	v4     []v4Range
	v6     []v6Range
}

// DefaultAllowlist contains loopback ranges that should never be banned.
var DefaultAllowlist = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

// Blocklist combines a lock-free static CIDR/range table, a TTL-aware dynamic ban map,
// and an allowlist that always takes precedence.
type Blocklist struct {
	static atomic.Pointer[staticTable]

	mu         sync.RWMutex
	allowlist  []netip.Prefix
	dynamic    map[netip.Prefix]BanRecord
	v4MaskBits []int // distinct prefix lengths present in dynamic IPv4 bans
	v6MaskBits []int // distinct prefix lengths present in dynamic IPv6 bans
}

// NewBlocklist creates a new Blocklist initialized with the given allowlist prefixes.
// If no prefixes are provided, DefaultAllowlist is used.
func NewBlocklist(allowlist ...netip.Prefix) *Blocklist {
	al := make([]netip.Prefix, 0, len(allowlist))
	if len(allowlist) == 0 {
		al = append(al, DefaultAllowlist...)
	} else {
		for _, p := range allowlist {
			if p.IsValid() {
				al = append(al, p.Masked())
			}
		}
	}
	bl := &Blocklist{
		allowlist: al,
		dynamic:   make(map[netip.Prefix]BanRecord),
	}
	bl.static.Store(&staticTable{})
	return bl
}

// SetAllowlist replaces the allowlist prefixes atomically under lock.
func (b *Blocklist) SetAllowlist(prefixes ...netip.Prefix) {
	al := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			al = append(al, p.Masked())
		}
	}
	b.mu.Lock()
	b.allowlist = al
	b.mu.Unlock()
}

// IsAllowed reports whether addr matches the allowlist.
func (b *Blocklist) IsAllowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.isAllowedLocked(addr)
}

func (b *Blocklist) isAllowedLocked(addr netip.Addr) bool {
	for _, p := range b.allowlist {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// SetStatic compiles, sorts, merges overlapping IP ranges, and atomically swaps
// the static blocklist table with zero lock contention on lookups.
func (b *Blocklist) SetStatic(ranges []IPRange, source string) {
	if source == "" {
		source = "static-blocklist"
	}
	var v4 []v4Range
	var v6 []v6Range

	for _, r := range ranges {
		s := r.Start.Unmap()
		e := r.End.Unmap()
		if !s.IsValid() || !e.IsValid() || s.Is4() != e.Is4() {
			continue
		}
		if s.Compare(e) > 0 {
			s, e = e, s
		}
		if s.Is4() {
			sa := s.As4()
			ea := e.As4()
			v4 = append(v4, v4Range{
				start: binary.BigEndian.Uint32(sa[:]),
				end:   binary.BigEndian.Uint32(ea[:]),
			})
		} else {
			v6 = append(v6, v6Range{
				start: s.As16(),
				end:   e.As16(),
			})
		}
	}

	v4 = mergeV4(v4)
	v6 = mergeV6(v6)

	b.static.Store(&staticTable{
		source: source,
		v4:     v4,
		v6:     v6,
	})
}

// StaticCount returns the number of merged ranges in the static table.
func (b *Blocklist) StaticCount() int {
	t := b.static.Load()
	if t == nil {
		return 0
	}
	return len(t.v4) + len(t.v6)
}

// Ban adds or extends a dynamic ban record. It returns false if the prefix is
// invalid, overlaps an allowlisted loopback/host, or is already banned with an
// equal or later expiry.
func (b *Blocklist) Ban(rec BanRecord) bool {
	if !rec.Prefix.IsValid() {
		return false
	}
	addr := rec.Prefix.Addr().Unmap()
	bits := rec.Prefix.Bits()
	if rec.Prefix.Addr().Is4In6() && bits >= 96 {
		bits -= 96
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()
	rec.Prefix = prefix

	b.mu.Lock()
	defer b.mu.Unlock()

	// Never ban an allowlisted address or a prefix that contains an allowlisted prefix.
	for _, al := range b.allowlist {
		if al.Overlaps(prefix) {
			return false
		}
	}

	if existing, ok := b.dynamic[prefix]; ok {
		if existing.ExpiresAt.IsZero() {
			return false
		}
		if !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(existing.ExpiresAt) {
			return false
		}
	}

	b.dynamic[prefix] = rec
	b.rebuildMaskBitsLocked()
	return true
}

// Unban removes a dynamic ban entry.
func (b *Blocklist) Unban(prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	prefix = normalizePrefix(prefix)
	b.mu.Lock()
	delete(b.dynamic, prefix)
	b.rebuildMaskBitsLocked()
	b.mu.Unlock()
}

// Lookup checks whether addr is currently blocked (using time.Now()).
func (b *Blocklist) Lookup(addr netip.Addr) (BanRecord, bool) {
	return b.LookupAt(addr, time.Now())
}

// LookupAt checks whether addr is blocked at the specified timestamp.
func (b *Blocklist) LookupAt(addr netip.Addr, now time.Time) (BanRecord, bool) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return BanRecord{}, false
	}

	b.mu.RLock()
	if b.isAllowedLocked(addr) {
		b.mu.RUnlock()
		return BanRecord{}, false
	}

	var maskBits []int
	if addr.Is4() {
		maskBits = b.v4MaskBits
	} else {
		maskBits = b.v6MaskBits
	}

	for _, bits := range maskBits {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if rec, ok := b.dynamic[p]; ok && !rec.IsExpired(now) {
			b.mu.RUnlock()
			return rec, true
		}
	}
	b.mu.RUnlock()

	t := b.static.Load()
	if t == nil {
		return BanRecord{}, false
	}
	if addr.Is4() {
		a := addr.As4()
		v := binary.BigEndian.Uint32(a[:])
		if containsV4(t.v4, v) {
			return BanRecord{
				Prefix: HostPrefix(addr),
				Rule:   t.source,
				Reason: t.source,
			}, true
		}
	} else {
		v := addr.As16()
		if containsV6(t.v6, v) {
			return BanRecord{
				Prefix: HostPrefix(addr),
				Rule:   t.source,
				Reason: t.source,
			}, true
		}
	}
	return BanRecord{}, false
}

// Sweep removes all expired dynamic bans and returns the count removed.
func (b *Blocklist) Sweep(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	removed := 0
	for p, rec := range b.dynamic {
		if rec.IsExpired(now) {
			delete(b.dynamic, p)
			removed++
		}
	}
	if removed > 0 {
		b.rebuildMaskBitsLocked()
	}
	return removed
}

// ActiveBans returns a snapshot of all non-expired dynamic bans.
func (b *Blocklist) ActiveBans(now time.Time) []BanRecord {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]BanRecord, 0, len(b.dynamic))
	for _, rec := range b.dynamic {
		if !rec.IsExpired(now) {
			out = append(out, rec)
		}
	}
	return out
}

// ImportBans loads unexpired dynamic ban records (e.g. from persistent storage on startup).
func (b *Blocklist) ImportBans(records []BanRecord, now time.Time) int {
	imported := 0
	for _, rec := range records {
		if rec.IsExpired(now) {
			continue
		}
		if b.Ban(rec) {
			imported++
		}
	}
	return imported
}

func (b *Blocklist) rebuildMaskBitsLocked() {
	v4Set := make(map[int]struct{}, 4)
	v6Set := make(map[int]struct{}, 4)
	for p := range b.dynamic {
		if p.Addr().Is4() {
			v4Set[p.Bits()] = struct{}{}
		} else {
			v6Set[p.Bits()] = struct{}{}
		}
	}
	b.v4MaskBits = mapKeysDesc(v4Set)
	b.v6MaskBits = mapKeysDesc(v6Set)
}

func mapKeysDesc(m map[int]struct{}) []int {
	if len(m) == 0 {
		return nil
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b int) int { return b - a })
	return keys
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr().Unmap()
	bits := p.Bits()
	if p.Addr().Is4In6() && bits >= 96 {
		bits -= 96
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

func mergeV4(in []v4Range) []v4Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b v4Range) int {
		if a.start < b.start {
			return -1
		}
		if a.start > b.start {
			return 1
		}
		if a.end < b.end {
			return -1
		}
		if a.end > b.end {
			return 1
		}
		return 0
	})
	out := in[:0]
	cur := in[0]
	for _, r := range in[1:] {
		if r.start <= cur.end || (cur.end < ^uint32(0) && r.start == cur.end+1) {
			if r.end > cur.end {
				cur.end = r.end
			}
		} else {
			out = append(out, cur)
			cur = r
		}
	}
	out = append(out, cur)
	return out
}

func containsV4(ranges []v4Range, v uint32) bool {
	_, found := slices.BinarySearchFunc(ranges, v, func(r v4Range, target uint32) int {
		if target < r.start {
			return 1
		}
		if target > r.end {
			return -1
		}
		return 0
	})
	return found
}

func mergeV6(in []v6Range) []v6Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b v6Range) int {
		if c := bytes.Compare(a.start[:], b.start[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.end[:], b.end[:])
	})
	out := in[:0]
	cur := in[0]
	for _, r := range in[1:] {
		if bytes.Compare(r.start[:], cur.end[:]) <= 0 || isNextV6(cur.end, r.start) {
			if bytes.Compare(r.end[:], cur.end[:]) > 0 {
				cur.end = r.end
			}
		} else {
			out = append(out, cur)
			cur = r
		}
	}
	out = append(out, cur)
	return out
}

func isNextV6(a, b [16]byte) bool {
	var carry uint16 = 1
	var next [16]byte
	for i := 15; i >= 0; i-- {
		sum := uint16(a[i]) + carry
		next[i] = byte(sum)
		carry = sum >> 8
	}
	if carry != 0 {
		return false
	}
	return next == b
}

func containsV6(ranges []v6Range, v [16]byte) bool {
	_, found := slices.BinarySearchFunc(ranges, v, func(r v6Range, target [16]byte) int {
		if bytes.Compare(target[:], r.start[:]) < 0 {
			return 1
		}
		if bytes.Compare(target[:], r.end[:]) > 0 {
			return -1
		}
		return 0
	})
	return found
}
