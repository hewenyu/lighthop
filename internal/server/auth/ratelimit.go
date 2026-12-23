package auth

import (
	"container/list"
	"hash/fnv"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRateLimitWindow      = 60 * time.Second
	DefaultRateLimitMaxFailures = 5
	DefaultRateLimitMaxEntries  = 8192
	rateLimitShardCount         = 16
)

type RateLimiterConfig struct {
	Window         time.Duration
	MaxFailures    int
	MaxEntries     int
	TrustedProxies []netip.Prefix
}

type rateLimitEntry struct {
	key      string
	failures []time.Time
}

type rateLimitShard struct {
	mu      sync.Mutex
	maxSize int
	entries map[string]*list.Element
	lru     *list.List
}

type LoginRateLimiter struct {
	window         time.Duration
	maxFailures    int
	trustedProxies []netip.Prefix
	shards         [rateLimitShardCount]rateLimitShard
}

func NewLoginRateLimiter(cfg RateLimiterConfig) *LoginRateLimiter {
	if cfg.Window <= 0 {
		cfg.Window = DefaultRateLimitWindow
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultRateLimitMaxFailures
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultRateLimitMaxEntries
	}
	perShard := cfg.MaxEntries / rateLimitShardCount
	if perShard < 1 {
		perShard = 1
	}
	rl := &LoginRateLimiter{
		window:         cfg.Window,
		maxFailures:    cfg.MaxFailures,
		trustedProxies: append([]netip.Prefix(nil), cfg.TrustedProxies...),
	}
	for i := range rl.shards {
		rl.shards[i] = rateLimitShard{
			maxSize: perShard,
			entries: make(map[string]*list.Element),
			lru:     list.New(),
		}
	}
	return rl
}

func (rl *LoginRateLimiter) ClientKey(r *http.Request) string {
	remoteIP, ok := parseHostIP(r.RemoteAddr)
	if !ok {
		return "unknown"
	}
	if len(rl.trustedProxies) > 0 && rl.isTrustedProxy(remoteIP) {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			chain := make([]netip.Addr, 0, len(xff)*2)
			for _, header := range xff {
				for _, part := range strings.Split(header, ",") {
					if addr, ok := parseIP(strings.TrimSpace(part)); ok {
						chain = append(chain, addr)
					}
				}
			}
			for i := len(chain) - 1; i >= 0; i-- {
				if !rl.isTrustedProxy(chain[i]) {
					return normalizeClientIP(chain[i])
				}
			}
		}
	}
	return normalizeClientIP(remoteIP)
}

func (rl *LoginRateLimiter) isTrustedProxy(addr netip.Addr) bool {
	for _, prefix := range rl.trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseHostIP(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	return parseIP(host)
}

func parseIP(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func normalizeClientIP(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (rl *LoginRateLimiter) shardFor(key string) *rateLimitShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &rl.shards[h.Sum32()%rateLimitShardCount]
}

func (rl *LoginRateLimiter) Allow(clientKey, normalizedUsername string, now time.Time) (bool, int) {
	ipKey := "ip:" + clientKey
	pairKey := "ipuser:" + clientKey + "\x00" + normalizedUsername

	ipOK, ipRetry := rl.checkKey(ipKey, now)
	pairOK, pairRetry := rl.checkKey(pairKey, now)
	if ipOK && pairOK {
		return true, 0
	}
	retry := ipRetry
	if pairRetry > retry {
		retry = pairRetry
	}
	if retry < 1 {
		retry = 1
	}
	return false, retry
}

func (rl *LoginRateLimiter) RecordFailure(clientKey, normalizedUsername string, now time.Time) {
	rl.recordKey("ip:"+clientKey, now)
	rl.recordKey("ipuser:"+clientKey+"\x00"+normalizedUsername, now)
}

func (rl *LoginRateLimiter) ResetUser(clientKey, normalizedUsername string) {
	key := "ipuser:" + clientKey + "\x00" + normalizedUsername
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if elem, ok := shard.entries[key]; ok {
		shard.lru.Remove(elem)
		delete(shard.entries, key)
	}
}

func (rl *LoginRateLimiter) checkKey(key string, now time.Time) (bool, int) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	elem, ok := shard.entries[key]
	if !ok {
		return true, 0
	}
	entry := elem.Value.(*rateLimitEntry)
	cutoff := now.Add(-rl.window)
	entry.failures = pruneOld(entry.failures, cutoff)
	if len(entry.failures) == 0 {
		shard.lru.Remove(elem)
		delete(shard.entries, key)
		return true, 0
	}
	shard.lru.MoveToFront(elem)
	if len(entry.failures) < rl.maxFailures {
		return true, 0
	}
	remaining := entry.failures[0].Add(rl.window).Sub(now)
	seconds := int(math.Ceil(remaining.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	return false, seconds
}

func (rl *LoginRateLimiter) recordKey(key string, now time.Time) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-rl.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		entry.failures = append(pruneOld(entry.failures, cutoff), now)
		shard.lru.MoveToFront(elem)
		return
	}
	if shard.lru.Len() >= shard.maxSize {
		if tail := shard.lru.Back(); tail != nil {
			evicted := tail.Value.(*rateLimitEntry)
			delete(shard.entries, evicted.key)
			shard.lru.Remove(tail)
		}
	}
	entry := &rateLimitEntry{
		key:      key,
		failures: []time.Time{now},
	}
	elem := shard.lru.PushFront(entry)
	shard.entries[key] = elem
}

func pruneOld(timestamps []time.Time, cutoff time.Time) []time.Time {
	keep := 0
	for keep < len(timestamps) && !timestamps[keep].After(cutoff) {
		keep++
	}
	if keep == 0 {
		return timestamps
	}
	remaining := len(timestamps) - keep
	if remaining == 0 {
		return timestamps[:0]
	}
	copy(timestamps, timestamps[keep:])
	return timestamps[:remaining]
}
