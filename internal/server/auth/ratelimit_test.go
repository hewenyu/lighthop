package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestRateLimiterFailClosedOnSaturatedInFlightShard(t *testing.T) {
	rl := NewLoginRateLimiter(RateLimiterConfig{
		Window:      60 * time.Second,
		MaxFailures: 5,
		MaxEntries:  2 * rateLimitShardCount,
	})
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	targetShard := &rl.shards[0]

	findIPKeyInShard := func(want *rateLimitShard, skip map[string]bool) string {
		for i := 0; i < 10000; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i)
			if skip[ip] {
				continue
			}
			if rl.shardFor("ip:"+ip) == want {
				return ip
			}
		}
		t.Fatal("failed to find client key for target shard")
		return ""
	}
	findUserNotInShard := func(ip string, avoid *rateLimitShard) string {
		for i := 0; i < 10000; i++ {
			user := fmt.Sprintf("user-%d", i)
			if rl.shardFor("ipuser:"+ip+"\x00"+user) != avoid {
				return user
			}
		}
		t.Fatal("failed to find username outside target shard")
		return ""
	}
	findUserInShard := func(ip string, want *rateLimitShard) string {
		for i := 0; i < 10000; i++ {
			user := fmt.Sprintf("pair-%d", i)
			if rl.shardFor("ipuser:"+ip+"\x00"+user) == want {
				return user
			}
		}
		t.Fatal("failed to find username inside target shard")
		return ""
	}

	used := make(map[string]bool)
	ip1 := findIPKeyInShard(targetShard, used)
	used[ip1] = true
	ip2 := findIPKeyInShard(targetShard, used)
	used[ip2] = true
	ip3 := findIPKeyInShard(targetShard, used)
	used[ip3] = true

	u1 := findUserNotInShard(ip1, targetShard)
	u2 := findUserNotInShard(ip2, targetShard)
	u3 := findUserNotInShard(ip3, targetShard)

	if ok, retry := rl.Reserve(ip1, u1, now); !ok || retry != 0 {
		t.Fatalf("Reserve(ip1) = (%v, %d), want (true, 0)", ok, retry)
	}
	if ok, retry := rl.Reserve(ip2, u2, now); !ok || retry != 0 {
		t.Fatalf("Reserve(ip2) = (%v, %d), want (true, 0)", ok, retry)
	}

	if ok, retry := rl.Reserve(ip3, u3, now); ok || retry < 1 {
		t.Fatalf("Reserve(ip3) on saturated shard = (%v, %d), want (false, >=1)", ok, retry)
	}

	targetShard.mu.Lock()
	e1, ok1 := targetShard.entries["ip:"+ip1]
	e2, ok2 := targetShard.entries["ip:"+ip2]
	_, ok3 := targetShard.entries["ip:"+ip3]
	shardLen := targetShard.lru.Len()
	var inFlight1, inFlight2 int
	if ok1 {
		inFlight1 = e1.Value.(*rateLimitEntry).inFlight
	}
	if ok2 {
		inFlight2 = e2.Value.(*rateLimitEntry).inFlight
	}
	targetShard.mu.Unlock()

	if !ok1 || !ok2 || ok3 || shardLen != 2 || inFlight1 != 1 || inFlight2 != 1 {
		t.Fatalf("target shard state corrupted: ok1=%v(inFlight=%d) ok2=%v(inFlight=%d) ok3=%v len=%d",
			ok1, inFlight1, ok2, inFlight2, ok3, shardLen)
	}

	otherShard := &rl.shards[1]
	ip4 := findIPKeyInShard(otherShard, used)
	u4 := findUserInShard(ip4, targetShard)
	if ok, retry := rl.Reserve(ip4, u4, now); ok || retry < 1 {
		t.Fatalf("Reserve(ip4, u4) with saturated pair shard = (%v, %d), want (false, >=1)", ok, retry)
	}

	otherShard.mu.Lock()
	_, leakedIP4 := otherShard.entries["ip:"+ip4]
	otherShard.mu.Unlock()
	if leakedIP4 {
		t.Fatalf("ip:%s reservation was not rolled back after pair shard saturation", ip4)
	}

	rl.CommitFailure(ip3, u3, now)
	targetShard.mu.Lock()
	_, stillOK1 := targetShard.entries["ip:"+ip1]
	_, stillOK2 := targetShard.entries["ip:"+ip2]
	_, addedIP3 := targetShard.entries["ip:"+ip3]
	targetShard.mu.Unlock()
	if !stillOK1 || !stillOK2 || addedIP3 {
		t.Fatalf("CommitFailure evicted in-flight entry on saturated shard: ok1=%v ok2=%v addedIP3=%v",
			stillOK1, stillOK2, addedIP3)
	}

	rl.CommitFailure(ip1, u1, now)
	later := now.Add(61 * time.Second)
	if ok, retry := rl.Reserve(ip3, u3, later); !ok || retry != 0 {
		t.Fatalf("Reserve(ip3) after ip1 settled and expired = (%v, %d), want (true, 0)", ok, retry)
	}
	rl.Release(ip2, u2)
	rl.Release(ip3, u3)
}

func TestClientKeyXFFPortZoneAndInvalidHalt(t *testing.T) {
	rl := NewLoginRateLimiter(RateLimiterConfig{
		TrustedProxies: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("fd00::/8"),
		},
	})
	cases := []struct {
		name       string
		remoteAddr string
		xff        []string
		want       string
	}{
		{
			name:       "strips ipv4 port on client hop",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, 198.51.100.7:54321, 10.9.9.9"},
			want:       "198.51.100.7",
		},
		{
			name:       "strips ipv6 bracketed port and zone",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, [2001:db8:abcd:1234::5%eth0]:54321, 10.9.9.9"},
			want:       "2001:db8:abcd:1234::/64",
		},
		{
			name:       "strips bare ipv6 zone",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, 2001:db8:abcd:1234::9%wlan0, 10.9.9.9"},
			want:       "2001:db8:abcd:1234::/64",
		},
		{
			name:       "halts immediately on invalid token after trusted hop",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, not-an-ip, 10.9.9.9"},
			want:       "10.9.9.9",
		},
		{
			name:       "halts immediately on empty token after trusted hop",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, , 10.9.9.9"},
			want:       "10.9.9.9",
		},
		{
			name:       "halts immediately on invalid port and falls back to remote",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, 198.51.100.7:badport"},
			want:       "10.1.2.3",
		},
		{
			name:       "halts immediately on multiple headers with invalid rightmost hop",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1", "garbage"},
			want:       "10.1.2.3",
		},
		{
			name:       "walks multiple headers right to left",
			remoteAddr: "10.1.2.3:9000",
			xff:        []string{"1.1.1.1, 198.51.100.42", "10.8.8.8:8080"},
			want:       "198.51.100.42",
		},
		{
			name:       "untrusted remote ignores xff",
			remoteAddr: "203.0.113.9:9000",
			xff:        []string{"198.51.100.1"},
			want:       "203.0.113.9",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := rl.ClientKey(req); got != tc.want {
				t.Fatalf("ClientKey() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRateLimiterProtectsActiveFailureWindowsAndCapsInFlightPerIP(t *testing.T) {
	rl := NewLoginRateLimiter(RateLimiterConfig{
		Window:      60 * time.Second,
		MaxFailures: 5,
		MaxEntries:  2 * rateLimitShardCount,
	})
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	targetShard := &rl.shards[0]
	var ips []string
	for i := 0; len(ips) < 3 && i < 10000; i++ {
		ip := fmt.Sprintf("198.51.101.%d", i)
		if rl.shardFor("ip:"+ip) == targetShard {
			ips = append(ips, ip)
		}
	}
	if len(ips) < 3 {
		t.Fatal("failed to find 3 IPs in target shard")
	}

	for i := 0; i < 5; i++ {
		rl.CommitFailure(ips[0], "victim", now)
	}
	rl.CommitFailure(ips[1], "other", now)

	// New IP in the same shard must NOT evict unexpired active failure window of ips[0].
	if ok, retry := rl.Reserve(ips[2], "attacker", now); ok || retry < 1 {
		t.Fatalf("Reserve(ips[2]) evicted active failure window: ok=%v retry=%d", ok, retry)
	}
	if ok, retry := rl.Reserve(ips[0], "victim", now); ok || retry < 1 {
		t.Fatalf("victim lockout was erased: ok=%v retry=%d", ok, retry)
	}

	// Single IP inFlight cap must prevent one IP from reserving >2 (or >1) concurrent login slots.
	rl2 := NewLoginRateLimiter(RateLimiterConfig{
		Window:      60 * time.Second,
		MaxFailures: 5,
	})
	if ok, _ := rl2.Reserve("203.0.113.10", "u1", now); !ok {
		t.Fatal("first in-flight reserve from IP should succeed")
	}
	if ok, retry := rl2.Reserve("203.0.113.10", "u2", now); ok || retry < 1 {
		t.Fatalf("second concurrent in-flight reserve from same IP = (%v, %d), want (false, >=1)", ok, retry)
	}
	rl2.Release("203.0.113.10", "u1")

	// Per-username failure limit (20/60s) stops distributed IP rotation.
	for i := 0; i < 20; i++ {
		rl2.CommitFailure(fmt.Sprintf("203.0.113.%d", i+1), "alice", now)
	}
	if ok, retry := rl2.Reserve("198.51.100.250", "alice", now); ok || retry < 1 {
		t.Fatalf("distributed 21st attempt for alice allowed: ok=%v retry=%d", ok, retry)
	}
	if ok, _ := rl2.Reserve("198.51.100.250", "bob", now); !ok {
		t.Fatal("unrelated user bob should not be blocked by alice lockout")
	}
	rl2.Release("198.51.100.250", "bob")
}

