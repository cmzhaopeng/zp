package repository

import (
	"context"
	"time"
)

type SecretRepository interface {
	Save(ctx context.Context, userID, encryptedSecret string) error
	Get(ctx context.Context, userID string) (string, error)
	Revoke(ctx context.Context, userID string) error
	Exists(ctx context.Context, userID string) (bool, error)
}

type ReplayRepository interface {
	IsUsed(ctx context.Context, key string) (bool, error)
	MarkUsed(ctx context.Context, key string, ttl time.Duration) error
}

type AuditRepository interface {
	Write(ctx context.Context, event AuditEvent) error
}

type AuditEvent struct {
	UserID    string
	Action    string
	Success   bool
	IPAddress string
	UserAgent string
}
