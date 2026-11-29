package iplist

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Ограничения на размер фильтра WinDivert: в нём не больше 256 проверок, а
// остальной фильтр (направление, протоколы, порты) занимает пару десятков.
const (
	maxFilterRanges4 = 48
	maxFilterRanges6 = 8
)

// u128 — адрес как 128-битное число (IPv4 — в младших 32 битах).
type u128 struct{ hi, lo uint64 }

func toU128(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func fromU128(v u128, v4 bool) netip.Addr {
	if v4 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v.hi)
	binary.BigEndian.PutUint64(b[8:], v.lo)
	return netip.AddrFrom16(b)
}

func (a u128) less(b u128) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }

func (a u128) sub(b u128) u128 {
	lo := a.lo - b.lo
	hi := a.hi - b.hi
	if a.lo < b.lo {
		hi--
	}
	return u128{hi, lo}
}

func (a u128) inc() u128 {
	if a.lo == ^uint64(0) {
		return u128{a.hi + 1, 0}
	}
	return u128{a.hi, a.lo + 1}
}

type addrRange struct{ lo, hi u128 }

// lastAddr — последний адрес подсети.
func lastAddr(p netip.Prefix) u128 {
	v := toU128(p.Addr())
	host := p.Addr().BitLen() - p.Bits()
	switch {
	case host >= 128:
		return u128{^uint64(0), ^uint64(0)}
	case host >= 64:
		return u128{v.hi | (1<<(host-64) - 1), ^uint64(0)}
	case host > 0:
		return u128{v.hi, v.lo | (1<<host - 1)}
	}
	return v
}

// ranges сливает подсети одного семейства в непересекающиеся диапазоны и, если их
// больше limit, склеивает соседей с самыми маленькими промежутками. Склеенный
// диапазон шире списка — лишние адреса отсеивает Contains уже в программе.
func ranges(prefixes []netip.Prefix, limit int) []addrRange {
	out := make([]addrRange, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, addrRange{toU128(p.Addr()), lastAddr(p)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].lo.less(out[j].lo) })
	merged := out[:0]
	for _, r := range out {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			// Пересекаются или идут подряд.
			if !last.hi.inc().less(r.lo) || last.hi == (u128{^uint64(0), ^uint64(0)}) {
				if last.hi.less(r.hi) {
					last.hi = r.hi
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	for len(merged) > limit {
		best := 0
		bestGap := merged[1].lo.sub(merged[0].hi)
		for i := 1; i+1 < len(merged); i++ {
			if gap := merged[i+1].lo.sub(merged[i].hi); gap.less(bestGap) {
				best, bestGap = i, gap
			}
		}
		merged[best].hi = merged[best+1].hi
		merged = append(merged[:best+1], merged[best+2:]...)
	}
	return merged
}

// Prefixes — записи списка.
func (s *Set) Prefixes() []netip.Prefix {
	if s == nil {
		return nil
	}
	return append([]netip.Prefix(nil), s.prefixes...)
}

// DestinationFilter — условие WinDivert «адрес назначения из списка»: по
// диапазону на запись, а для длинных списков — склеенные диапазоны, которые
// накрывают все записи. Пустая строка — список пуст.
func (s *Set) DestinationFilter() string {
	var v4, v6 []netip.Prefix
	for _, p := range s.Prefixes() {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	var parts []string
	for _, fam := range []struct {
		prefixes []netip.Prefix
		field    string
		limit    int
		v4       bool
	}{{v4, "ip.DstAddr", maxFilterRanges4, true}, {v6, "ipv6.DstAddr", maxFilterRanges6, false}} {
		for _, r := range ranges(fam.prefixes, fam.limit) {
			lo, hi := fromU128(r.lo, fam.v4), fromU128(r.hi, fam.v4)
			if lo == hi {
				parts = append(parts, fmt.Sprintf("%s == %s", fam.field, lo))
			} else {
				parts = append(parts, fmt.Sprintf("(%s >= %s and %s <= %s)", fam.field, lo, fam.field, hi))
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, " or ") + ")"
}
