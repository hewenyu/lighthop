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
	DefaultRateLimitWindow             = 60 * time.Second
	DefaultRateLimitMaxFailures        = 5
	DefaultRateLimitMaxInFlightPerIP   = 1
	DefaultRateLimitMaxUserFailures    = 20
	DefaultRateLimitMaxEntries         = 8192
	DefaultRegisterMaxRequestsPerIP    = 10
	DefaultRegisterMaxInFlightPerIP    = 1
	DefaultRefreshMaxRequestsPerIP     = 30
	DefaultRefreshMaxPerFamily         = 10
	DefaultRefreshMaxFailuresPerIP     = 10
	DefaultRefreshMaxFailuresPerToken  = 10
	rateLimitShardCount                = 16
)

type RateLimiterConfig struct {
	Window          time.Duration
	MaxFailures     int
	MaxInFlightPerIP int
	MaxUserFailures int
	MaxEntries      int
	TrustedProxies  []netip.Prefix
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

type rateLimitTable struct {
	window time.Duration
	shards [rateLimitShardCount]rateLimitShard
}

func newRateLimitTable(window time.Duration, maxEntries int) rateLimitTable {
	perShard := maxEntries / rateLimitShardCount
	if perShard < 1 {
		perShard = 1
	}
	var t rateLimitTable
	t.window = window
	for i := range t.shards {
		t.shards[i] = rateLimitShard{
			maxSize: perShard,
			entries: make(map[string]*list.Element),
			lru:     list.New(),
		}
	}
	return t
}

func (t *rateLimitTable) shardFor(key string) *rateLimitShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &t.shards[h.Sum32()%rateLimitShardCount]
}

func (t *rateLimitTable) reserve(key string, now time.Time, maxEvents, maxInFlight int) (bool, int) {
	shard := t.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-t.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		entry.failures = pruneOld(entry.failures, cutoff)
		if maxInFlight > 0 && entry.inFlight >= maxInFlight {
			shard.lru.MoveToFront(elem)
			return false, 1
		}
		if len(entry.failures)+entry.inFlight >= maxEvents {
			shard.lru.MoveToFront(elem)
			return false, retryAfterSeconds(entry.failures, t.window, now)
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

func (t *rateLimitTable) commit(key string, now time.Time) {
	shard := t.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-t.window)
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

func (t *rateLimitTable) release(key string, clearFailures bool) {
	shard := t.shardFor(key)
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

func (t *rateLimitTable) isLimited(key string, now time.Time, maxEvents int) (bool, int) {
	shard := t.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	elem, ok := shard.entries[key]
	if !ok {
		return false, 0
	}
	cutoff := now.Add(-t.window)
	entry := elem.Value.(*rateLimitEntry)
	entry.failures = pruneOld(entry.failures, cutoff)
	if len(entry.failures) >= maxEvents {
		shard.lru.MoveToFront(elem)
		return true, retryAfterSeconds(entry.failures, t.window, now)
	}
	if len(entry.failures) == 0 && entry.inFlight == 0 {
		shard.lru.Remove(elem)
		delete(shard.entries, key)
	}
	return false, 0
}

func (t *rateLimitTable) allowEvent(key string, now time.Time, maxEvents int) (bool, int) {
	shard := t.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-t.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		entry.failures = pruneOld(entry.failures, cutoff)
		if len(entry.failures) >= maxEvents {
			shard.lru.MoveToFront(elem)
			return false, retryAfterSeconds(entry.failures, t.window, now)
		}
		entry.failures = append(entry.failures, now)
		shard.lru.MoveToFront(elem)
		return true, 0
	}
	if !evictIfFull(shard, cutoff) {
		return false, 1
	}
	entry := &rateLimitEntry{
		key:      key,
		failures: []time.Time{now},
	}
	elem := shard.lru.PushFront(entry)
	shard.entries[key] = elem
	return true, 0
}

func retryAfterSeconds(timestamps []time.Time, window time.Duration, now time.Time) int {
	if len(timestamps) == 0 {
		return 1
	}
	remaining := timestamps[0].Add(window).Sub(now)
	seconds := int(math.Ceil(remaining.Seconds()))
	if seconds < 1 {
		return 1
	}
	return seconds
}

type LoginRateLimiter struct {
	window           time.Duration
	maxFailures      int
	maxInFlightPerIP int
	maxUserFailures  int
	trustedProxies   []netip.Prefix
	shards           [rateLimitShardCount]rateLimitShard
	userTable        rateLimitTable
	registerTable    rateLimitTable
	refreshTable     rateLimitTable
}

func NewLoginRateLimiter(cfg RateLimiterConfig) *LoginRateLimiter {
	if cfg.Window <= 0 {
		cfg.Window = DefaultRateLimitWindow
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultRateLimitMaxFailures
	}
	if cfg.MaxInFlightPerIP <= 0 {
		cfg.MaxInFlightPerIP = DefaultRateLimitMaxInFlightPerIP
	}
	if cfg.MaxUserFailures <= 0 {
		cfg.MaxUserFailures = DefaultRateLimitMaxUserFailures
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultRateLimitMaxEntries
	}
	perShard := cfg.MaxEntries / rateLimitShardCount
	if perShard < 1 {
		perShard = 1
	}
	rl := &LoginRateLimiter{
		window:           cfg.Window,
		maxFailures:      cfg.MaxFailures,
		maxInFlightPerIP: cfg.MaxInFlightPerIP,
		maxUserFailures:  cfg.MaxUserFailures,
		trustedProxies:   append([]netip.Prefix(nil), cfg.TrustedProxies...),
		userTable:        newRateLimitTable(cfg.Window, cfg.MaxEntries),
		registerTable:    newRateLimitTable(cfg.Window, cfg.MaxEntries),
		refreshTable:     newRateLimitTable(cfg.Window, cfg.MaxEntries),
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
			lastTrusted := remoteIP
			// Walk raw headers right-to-left and stop on the first malformed hop so proxies emitting ip:port or forged garbage never expose spoofed leftmost entries.
			for hi := len(xff) - 1; hi >= 0; hi-- {
				parts := strings.Split(xff[hi], ",")
				for pi := len(parts) - 1; pi >= 0; pi-- {
					addr, ok := parseForwardedIP(strings.TrimSpace(parts[pi]))
					if !ok {
						return normalizeClientIP(lastTrusted)
					}
					if !rl.isTrustedProxy(addr) {
						return normalizeClientIP(addr)
					}
					lastTrusted = addr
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

func parseForwardedIP(token string) (netip.Addr, bool) {
	if token == "" {
		return netip.Addr{}, false
	}
	if host, port, err := net.SplitHostPort(token); err == nil {
		if !isValidPort(port) {
			return netip.Addr{}, false
		}
		return parseIP(host)
	}
	return parseIP(token)
}

func isValidPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	val := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		val = val*10 + int(c-'0')
	}
	return val >= 1 && val <= 65535
}

func parseIP(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func normalizeClientIP(addr netip.Addr) string {
	addr = addr.WithZone("").Unmap()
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
	userKey := "user:" + normalizedUsername

	if ok, retry := rl.reserveKey(ipKey, now, rl.maxFailures, rl.maxInFlightPerIP); !ok {
		return false, retry
	}
	if ok, retry := rl.reserveKey(pairKey, now, rl.maxFailures, 0); !ok {
		rl.releaseKey(ipKey, false)
		return false, retry
	}
	if ok, retry := rl.userTable.reserve(userKey, now, rl.maxUserFailures, 0); !ok {
		rl.releaseKey(pairKey, false)
		rl.releaseKey(ipKey, false)
		return false, retry
	}
	return true, 0
}

func (rl *LoginRateLimiter) CommitFailure(clientKey, normalizedUsername string, now time.Time) {
	rl.commitFailureKey("ip:"+clientKey, now)
	rl.commitFailureKey("ipuser:"+clientKey+"\x00"+normalizedUsername, now)
	rl.userTable.commit("user:"+normalizedUsername, now)
}

func (rl *LoginRateLimiter) ReleaseSuccess(clientKey, normalizedUsername string) {
	rl.releaseKey("ip:"+clientKey, false)
	rl.releaseKey("ipuser:"+clientKey+"\x00"+normalizedUsername, true)
	// Preserve cross-IP failure counts for the username so a legitimate login cannot reset a distributed attack window.
	rl.userTable.release("user:"+normalizedUsername, false)
}

func (rl *LoginRateLimiter) Release(clientKey, normalizedUsername string) {
	rl.releaseKey("ip:"+clientKey, false)
	rl.releaseKey("ipuser:"+clientKey+"\x00"+normalizedUsername, false)
	rl.userTable.release("user:"+normalizedUsername, false)
}

func (rl *LoginRateLimiter) ReserveRegister(clientKey string, now time.Time) (bool, int) {
	return rl.registerTable.reserve("reg:"+clientKey, now, DefaultRegisterMaxRequestsPerIP, DefaultRegisterMaxInFlightPerIP)
}

func (rl *LoginRateLimiter) CommitRegister(clientKey string, now time.Time) {
	rl.registerTable.commit("reg:"+clientKey, now)
}

func (rl *LoginRateLimiter) ReleaseRegister(clientKey string) {
	rl.registerTable.release("reg:"+clientKey, false)
}

func (rl *LoginRateLimiter) AllowRefreshIP(clientKey string, now time.Time) (bool, int) {
	if limited, retry := rl.refreshTable.isLimited("rfailip:"+clientKey, now, DefaultRefreshMaxFailuresPerIP); limited {
		return false, retry
	}
	return rl.refreshTable.allowEvent("rip:"+clientKey, now, DefaultRefreshMaxRequestsPerIP)
}

func (rl *LoginRateLimiter) CheckRefreshTokenFailure(tokenHash string, now time.Time) (bool, int) {
	limited, retry := rl.refreshTable.isLimited("rtokfail:"+tokenHash, now, DefaultRefreshMaxFailuresPerToken)
	return !limited, retry
}

func (rl *LoginRateLimiter) CheckRefreshFamily(familyID string, now time.Time) (bool, int) {
	limited, retry := rl.refreshTable.isLimited("rfam:"+familyID, now, DefaultRefreshMaxPerFamily)
	return !limited, retry
}

func (rl *LoginRateLimiter) RecordRefreshFamily(familyID string, now time.Time) {
	rl.refreshTable.commit("rfam:"+familyID, now)
}

func (rl *LoginRateLimiter) RecordRefreshFailure(clientKey, tokenHash string, now time.Time) {
	rl.refreshTable.commit("rfailip:"+clientKey, now)
	rl.refreshTable.commit("rtokfail:"+tokenHash, now)
}

func (rl *LoginRateLimiter) reserveKey(key string, now time.Time, maxFailures, maxInFlight int) (bool, int) {
	shard := rl.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	cutoff := now.Add(-rl.window)
	if elem, ok := shard.entries[key]; ok {
		entry := elem.Value.(*rateLimitEntry)
		entry.failures = pruneOld(entry.failures, cutoff)
		if maxInFlight > 0 && entry.inFlight >= maxInFlight {
			shard.lru.MoveToFront(elem)
			return false, 1
		}
		if len(entry.failures)+entry.inFlight >= maxFailures {
			shard.lru.MoveToFront(elem)
			return false, retryAfterSeconds(entry.failures, rl.window, now)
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
	}
	// Refuse to evict unexpired active failure windows so IPv6/XFF rotation cannot erase lockouts.
	return false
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
