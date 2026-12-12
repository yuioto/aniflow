package guard

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
)

// ParseBlocklist parses common IP blocklist text formats into IPRanges:
//   - Single IPs:   1.2.3.4, 2001:db8::1
//   - CIDR:         1.2.3.0/24, 2001:db8::/32
//   - Bare range:   1.2.3.0-1.2.3.255
//   - PeerGuardian: Description text:1.2.3.0-1.2.3.255
//
// Blank lines and lines starting with '#', '//', or ';' are ignored.
// Malformed lines are skipped silently so partial/noisy community lists load reliably.
func ParseBlocklist(r io.Reader) ([]IPRange, error) {
	var out []IPRange
	scanner := bufio.NewScanner(r)
	// Support long lines in community lists.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if rng, ok := parseBlocklistLine(line); ok {
			out = append(out, rng)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseBlocklistLine(line string) (IPRange, bool) {
	// Strip inline '#' comment if present.
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
		if line == "" {
			return IPRange{}, false
		}
	}

	// Fast path: plain CIDR or single IP.
	if rng, ok := parseCIDROrIP(line); ok {
		return rng, true
	}

	// Range format: either "start-end" or PeerGuardian "desc:start-end".
	if dash := strings.IndexByte(line, '-'); dash > 0 {
		left := strings.TrimSpace(line[:dash])
		right := strings.TrimSpace(line[dash+1:])
		if start, err1 := netip.ParseAddr(left); err1 == nil {
			if end, err2 := netip.ParseAddr(right); err2 == nil {
				return IPRange{Start: start.Unmap(), End: end.Unmap()}, true
			}
		}
		// PeerGuardian format: split description before the IP range.
		// Handle IPv4 "Desc:1.2.3.4-1.2.3.5" cleanly by taking substring after last ':'.
		if colon := strings.LastIndexByte(left, ':'); colon >= 0 {
			candStart := strings.TrimSpace(left[colon+1:])
			if start, err1 := netip.ParseAddr(candStart); err1 == nil {
				if end, err2 := netip.ParseAddr(right); err2 == nil {
					return IPRange{Start: start.Unmap(), End: end.Unmap()}, true
				}
			}
		}
	}

	return IPRange{}, false
}

func parseCIDROrIP(s string) (IPRange, bool) {
	if strings.ContainsRune(s, '/') {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return IPRange{}, false
		}
		return prefixToRange(p), true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return IPRange{}, false
	}
	addr = addr.Unmap()
	return IPRange{Start: addr, End: addr}, true
}

// prefixToRange converts a netip.Prefix into an inclusive [Start, End] IPRange.
func prefixToRange(p netip.Prefix) IPRange {
	p = normalizePrefix(p)
	start := p.Addr()
	if start.Is4() {
		a := start.As4()
		base := binary.BigEndian.Uint32(a[:])
		hostBits := uint(32 - p.Bits())
		var mask uint32
		if hostBits == 32 {
			mask = ^uint32(0)
		} else if hostBits > 0 {
			mask = (uint32(1) << hostBits) - 1
		}
		var endBytes [4]byte
		binary.BigEndian.PutUint32(endBytes[:], base|mask)
		return IPRange{Start: start, End: netip.AddrFrom4(endBytes)}
	}

	b := start.As16()
	hostBits := 128 - p.Bits()
	for i := 15; i >= 0 && hostBits > 0; i-- {
		if hostBits >= 8 {
			b[i] = 0xff
			hostBits -= 8
		} else {
			b[i] |= byte((1 << hostBits) - 1)
			hostBits = 0
		}
	}
	return IPRange{Start: start, End: netip.AddrFrom16(b)}
}
