package relay

import (
	"hash/fnv"
	"net/netip"
	"sync"
	"time"
)

const defaultMinBurstBytes = 4800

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
	tokens     float64
	lastRefill time.Time
}

type ipLimiterShard struct {
	mu             sync.Mutex
	entries        map[netip.Addr]*ipBucketEntry
	overflow       ipBucketEntry
	overflowActive bool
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
			var oldestKey netip.Addr
			var oldestTime time.Time
			first := true
			for k, v := range sh.entries {
				if first || v.lastRefill.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastRefill
					first = false
				}
			}
			// Guard against eviction-reset attacks: if all entries are still active, spill into a shared shard bucket.
			if !first && now.Sub(oldestTime) < ipLimiterActiveEvictGuard {
				if !sh.overflowActive {
					sh.overflow = ipBucketEntry{
						tokens:     l.burst,
						lastRefill: now,
					}
					sh.overflowActive = true
				}
				return l.consumeEntry(&sh.overflow, now)
			}
			if !first {
				delete(sh.entries, oldestKey)
			}
		}
		sh.entries[addr] = &ipBucketEntry{
			tokens:     l.burst - 1,
			lastRefill: now,
		}
		return true
	}

	return l.consumeEntry(e, now)
}
