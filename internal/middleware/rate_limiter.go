package middleware

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	apperrors "GoAuth/internal/errors"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local max_req = tonumber(ARGV[3])
local member = ARGV[4]

redis.call("ZREMRANGEBYSCORE", key, 0, now - window)
local count = redis.call("ZCARD", key)

if count < max_req then
	redis.call("ZADD", key, now, member)
	redis.call("PEXPIRE", key, window + 1000)
	return {1, 0}
end

local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
local retry_after = math.ceil(window / 1000)
if #oldest >= 2 then
	local diff = math.ceil((tonumber(oldest[2]) + window - now) / 1000)
	if diff > 0 then
		retry_after = diff
	else
		retry_after = 1
	end
end
return {0, retry_after}
`)

type RateLimiter struct {
	redisClient *redis.Client
	mu          sync.Mutex
	memoryStore map[string][]time.Time
	lastSweep   time.Time
}

func NewRateLimiter(redisClient *redis.Client) *RateLimiter {
	return &RateLimiter{
		redisClient: redisClient,
		memoryStore: make(map[string][]time.Time),
		lastSweep:   time.Now(),
	}
}

func (rl *RateLimiter) Limit(keyPrefix string, maxRequests int, window time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := fmt.Sprintf("ratelimit:%s:%s", keyPrefix, c.ClientIP())

		allowed, retryAfter := rl.allow(c.Request.Context(), key, maxRequests, window)
		if !allowed {
			c.Header("Retry-After", strconv.Itoa(retryAfter))
			apperrors.Write(c, apperrors.ErrRateLimitExceeded)
			return
		}

		c.Next()
	}
}

func (rl *RateLimiter) allow(ctx context.Context, key string, maxRequests int, window time.Duration) (bool, int) {
	if rl.redisClient != nil {
		allowed, retryAfter, err := rl.allowRedis(ctx, key, maxRequests, window)
		if err == nil {
			return allowed, retryAfter
		}
	}
	return rl.allowMemory(key, maxRequests, window)
}

func (rl *RateLimiter) allowRedis(ctx context.Context, key string, maxRequests int, window time.Duration) (bool, int, error) {
	now := time.Now().UnixMilli()
	member := fmt.Sprintf("%d:%s", now, uuid.NewString())

	res, err := slidingWindowScript.Run(ctx, rl.redisClient, []string{key}, now, window.Milliseconds(), maxRequests, member).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(res) < 2 {
		return false, 0, fmt.Errorf("unexpected rate limiter result")
	}
	return res[0] == 1, int(res[1]), nil
}

func (rl *RateLimiter) allowMemory(key string, maxRequests int, window time.Duration) (bool, int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-window)

	if now.Sub(rl.lastSweep) > window || len(rl.memoryStore) > 1000 {
		rl.sweepLocked(cutoff)
		rl.lastSweep = now
	}

	valid := filterAfter(rl.memoryStore[key], cutoff)
	if len(valid) < maxRequests {
		valid = append(valid, now)
		rl.memoryStore[key] = valid
		return true, 0
	}

	rl.memoryStore[key] = valid
	retryAfter := int(valid[0].Add(window).Sub(now).Seconds())
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

func (rl *RateLimiter) sweepLocked(cutoff time.Time) {
	for k, timestamps := range rl.memoryStore {
		valid := filterAfter(timestamps, cutoff)
		if len(valid) == 0 {
			delete(rl.memoryStore, k)
		} else {
			rl.memoryStore[k] = valid
		}
	}
}

func filterAfter(timestamps []time.Time, cutoff time.Time) []time.Time {
	var valid []time.Time
	for _, t := range timestamps {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	return valid
}
