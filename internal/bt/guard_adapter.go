package bt

import (
	"net"
	"net/netip"

	"github.com/anacrolix/torrent/iplist"
	"github.com/yuioto/aniflow/pkg/guard"
)

// guardRanger adapts the zero-dependency guard.Blocklist to anacrolix/torrent's iplist.Ranger.
type guardRanger struct {
	bl *guard.Blocklist
}

func newGuardRanger(bl *guard.Blocklist) iplist.Ranger {
	if bl == nil {
		return nil
	}
	return guardRanger{bl: bl}
}

func (r guardRanger) Lookup(ip net.IP) (iplist.Range, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return iplist.Range{}, false
	}
	if rec, blocked := r.bl.Lookup(addr); blocked {
		return iplist.Range{
			First:       ip,
			Last:        ip,
			Description: rec.Reason,
		}, true
	}
	return iplist.Range{}, false
}

func (r guardRanger) NumRanges() int {
	return r.bl.StaticCount()
}
