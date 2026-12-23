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
	inFlight int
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

func (rl *LoginRateLimiter) Reserve(clientKey, normalizedUsername string, now time.Time) (bool, int) {
	ipKey := "ip:" + clientKey
	pairKey := "ipuser:" + clientKey + "\x00" + normalizedUsername

	if ok, retry := rl.reserveKey(ipKey, now); !ok {
		return false, retry
	}
	if ok, retry := rl.reserveKey(pairKey, now); !ok {
		rl.releaseKey(ipKey, false)
		return false, retry
	}
	return true, 0
}

func (rl *LoginRateLimiter) CommitFailure(clientKey, normalizedUsername string, now time.Time) {
	rl.commitFailureKey("ip:"+clientKey, now)
	rl.commitFailureKey("ipuser:"+clientKey+"\x00"+normalizedUsername, now)
}

func (rl *LoginRateLimiter) ReleaseSuccess(clientKey, normalizedUsername string) {
	rl.releaseKey("ip:"+clientKey, false)
	rl.releaseKey("ipuser:"+clientKey+"\x00"+normalizedUsername, true)
}

func (rl *LoginRateLimiter) Release(clientKey, normalizedUsername string) {
	rl.releaseKey("ip:"+clientKey, false)
	rl.releaseKey("ipuser:"+clientKey+"\x00"+normalizedUsername, false)
}

func (rl *LoginRateLimiter) reserveKey(key string, now time.Time) (bool, int) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-rl.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		entry.failures = pruneOld(entry.failures, cutoff)
		if len(entry.failures)+entry.inFlight >= rl.maxFailures {
			shard.lru.MoveToFront(elem)
			if len(entry.failures) > 0 {
				remaining := entry.failures[0].Add(rl.window).Sub(now)
				seconds := int(math.Ceil(remaining.Seconds()))
				if seconds < 1 {
					seconds = 1
				}
				return false, seconds
			}
			return false, 1
		}
		entry.inFlight++
		shard.lru.MoveToFront(elem)
		return true, 0
	}

	if !evictIfFull(shard, cutoff) {
		return false, 1
	}
	entry := &rateLimitEntry{
		key:      key,
		inFlight: 1,
	}
	elem := shard.lru.PushFront(entry)
	shard.entries[key] = elem
	return true, 0
}

func (rl *LoginRateLimiter) commitFailureKey(key string, now time.Time) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-rl.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		if entry.inFlight > 0 {
			entry.inFlight--
		}
		entry.failures = append(pruneOld(entry.failures, cutoff), now)
		shard.lru.MoveToFront(elem)
		return
	}
	if !evictIfFull(shard, cutoff) {
		return
	}
	entry := &rateLimitEntry{
		key:      key,
		failures: []time.Time{now},
	}
	elem := shard.lru.PushFront(entry)
	shard.entries[key] = elem
}

func (rl *LoginRateLimiter) releaseKey(key string, clearFailures bool) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	elem, ok := shard.entries[key]
	if !ok {
		return
	}
	entry := elem.Value.(*rateLimitEntry)
	if entry.inFlight > 0 {
		entry.inFlight--
	}
	if clearFailures {
		entry.failures = entry.failures[:0]
	}
	if len(entry.failures) == 0 && entry.inFlight == 0 {
		shard.lru.Remove(elem)
		delete(shard.entries, key)
	}
}

func evictIfFull(shard *rateLimitShard, cutoff time.Time) bool {
	if shard.lru.Len() < shard.maxSize {
		return true
	}
	var victim *list.Element
	for cur := shard.lru.Back(); cur != nil; cur = cur.Prev() {
		entry := cur.Value.(*rateLimitEntry)
		if entry.inFlight != 0 {
			continue
		}
		entry.failures = pruneOld(entry.failures, cutoff)
		if len(entry.failures) == 0 {
			delete(shard.entries, entry.key)
			shard.lru.Remove(cur)
			return true
		}
		if victim == nil {
			victim = cur
		}
	}
	if victim == nil {
		return false
	}
	evicted := victim.Value.(*rateLimitEntry)
	delete(shard.entries, evicted.key)
	shard.lru.Remove(victim)
	return true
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
