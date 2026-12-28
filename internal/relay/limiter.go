package relay

import (
	"hash/fnv"
	"net/netip"
	"sync"
	"time"
)

const defaultMinBurstBytes = 4800

// bpsToBytesPerSec rounds positive bitrates up to at least 1 byte/sec so 1..7 bps cannot collapse to 0 (unlimited).
func bpsToBytesPerSec(bps int64) int64 {
	if bps <= 0 {
		return 0
	}
	q := bps / 8
	if bps%8 != 0 {
		q++
	}
	if q < 1 {
		return 1
	}
	return q
}

type TokenBucket struct {
	mu              sync.Mutex
	rateBytesPerSec float64
	burstBytes      float64
	tokens          float64
	lastRefill      time.Time
}

func NewTokenBucket(rateBytesPerSec int64, burstBytes int64, now time.Time) *TokenBucket {
	if rateBytesPerSec <= 0 {
		return nil
	}
	if burstBytes <= 0 {
		burstBytes = rateBytesPerSec / 4
		if burstBytes < defaultMinBurstBytes {
			burstBytes = defaultMinBurstBytes
		}
	}
	return &TokenBucket{
		rateBytesPerSec: float64(rateBytesPerSec),
		burstBytes:      float64(burstBytes),
		tokens:          float64(burstBytes),
		lastRefill:      now,
	}
}

// AllowN performs non-blocking admission control and immediately drops excess bytes without sleeping or queueing.
func (tb *TokenBucket) AllowN(now time.Time, n int) bool {
	if tb == nil || n <= 0 {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()

	if now.After(tb.lastRefill) {
		elapsed := now.Sub(tb.lastRefill).Seconds()
		tb.tokens += elapsed * tb.rateBytesPerSec
		if tb.tokens > tb.burstBytes {
			tb.tokens = tb.burstBytes
		}
		tb.lastRefill = now
	}
	cost := float64(n)
	if tb.tokens < cost {
		return false
	}
	tb.tokens -= cost
	return true
}

const (
	ipLimiterShards           = 16
	ipLimiterActiveEvictGuard = 10 * time.Second
)

func normalizeAddrKey(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

type ipBucketEntry struct {
	addr       netip.Addr
	tokens     float64
	lastRefill time.Time
	prev       *ipBucketEntry
	next       *ipBucketEntry
}

type ipLimiterShard struct {
	mu             sync.Mutex
	entries        map[netip.Addr]*ipBucketEntry
	head           *ipBucketEntry // most recently used
	tail           *ipBucketEntry // least recently used
	overflow       ipBucketEntry
	overflowActive bool
}

func (sh *ipLimiterShard) pushFront(e *ipBucketEntry) {
	e.prev = nil
	e.next = sh.head
	if sh.head != nil {
		sh.head.prev = e
	} else {
		sh.tail = e
	}
	sh.head = e
}

func (sh *ipLimiterShard) remove(e *ipBucketEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		sh.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		sh.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (sh *ipLimiterShard) moveToFront(e *ipBucketEntry) {
	if sh.head == e {
		return
	}
	sh.remove(e)
	sh.pushFront(e)
}

type IPLimiter struct {
	shards    [ipLimiterShards]ipLimiterShard
	rate      float64
	burst     float64
	maxPerShd int
}

func NewIPLimiter(ratePerSec float64, burst float64, maxTotal int) *IPLimiter {
	if maxTotal < ipLimiterShards {
		maxTotal = ipLimiterShards
	}
	l := &IPLimiter{
		rate:      ratePerSec,
		burst:     burst,
		maxPerShd: (maxTotal + ipLimiterShards - 1) / ipLimiterShards,
	}
	for i := range l.shards {
		l.shards[i].entries = make(map[netip.Addr]*ipBucketEntry)
	}
	return l
}

func (l *IPLimiter) consumeEntry(e *ipBucketEntry, now time.Time) bool {
	if now.After(e.lastRefill) {
		elapsed := now.Sub(e.lastRefill).Seconds()
		e.tokens += elapsed * l.rate
		if e.tokens > l.burst {
			e.tokens = l.burst
		}
		e.lastRefill = now
	}
	if e.tokens < 1 {
		return false
	}
	e.tokens -= 1
	return true
}

func (l *IPLimiter) Allow(addr netip.Addr, now time.Time) bool {
	addr = normalizeAddrKey(addr)
	h := fnv.New32a()
	b := addr.As16()
	_, _ = h.Write(b[:])
	sh := &l.shards[h.Sum32()%ipLimiterShards]

	sh.mu.Lock()
	defer sh.mu.Unlock()

	e := sh.entries[addr]
	if e == nil {
		if len(sh.entries) >= l.maxPerShd {
			oldest := sh.tail
			// Guard against eviction-reset attacks: if the LRU entry is still active, spill into a shared shard bucket.
			if oldest != nil && now.Sub(oldest.lastRefill) < ipLimiterActiveEvictGuard {
				if !sh.overflowActive {
					sh.overflow = ipBucketEntry{
						tokens:     l.burst,
						lastRefill: now,
					}
					sh.overflowActive = true
				}
				return l.consumeEntry(&sh.overflow, now)
			}
			if oldest != nil {
				sh.remove(oldest)
				delete(sh.entries, oldest.addr)
			}
		}
		entry := &ipBucketEntry{
			addr:       addr,
			tokens:     l.burst - 1,
			lastRefill: now,
		}
		sh.entries[addr] = entry
		sh.pushFront(entry)
		return true
	}

	sh.moveToFront(e)
	return l.consumeEntry(e, now)
}
