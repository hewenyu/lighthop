package auth

import (
	"fmt"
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
