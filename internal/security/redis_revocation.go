package security

import (
	"context"
	"errors"
	"github.com/redis/go-redis/v9"
	"time"
)

type RedisRevocationChecker struct {
	client *redis.Client
}

func NewRedisRevocationChecker(client *redis.Client) *RedisRevocationChecker {
	return &RedisRevocationChecker{
		client: client,
	}
}

func (r *RedisRevocationChecker) key(userID string) string {
	return "revoked:" + userID
}

func (r *RedisRevocationChecker) Revoke(ctx context.Context, userID string, ttl time.Duration) error {
	return r.client.Set(ctx, r.key(userID), "1", ttl).Err()
}
func (r *RedisRevocationChecker) IsRevoked(ctx context.Context, userID string) (bool, error) {
	_, err := r.client.Get(ctx, r.key(userID)).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (r *RedisRevocationChecker) Unrevoke(ctx context.Context, userID string) error {
	return r.client.Del(ctx, r.key(userID)).Err()
}
