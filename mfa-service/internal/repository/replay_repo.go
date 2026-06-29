package repository

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

type redisReplayRepository struct {
	rdb *redis.Client
}

func NewReplayRepository(rdb *redis.Client) ReplayRepository {
	return &redisReplayRepository{rdb: rdb}
}

func (r *redisReplayRepository) IsUsed(ctx context.Context, key string) (bool, error) {
	n, err := r.rdb.Exists(ctx, "mfa:replay:"+key).Result()
	return n > 0, err
}

func (r *redisReplayRepository) MarkUsed(ctx context.Context, key string, ttl time.Duration) error {
	return r.rdb.Set(ctx, "mfa:replay:"+key, 1, ttl).Err()
}
