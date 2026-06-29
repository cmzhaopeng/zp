package repository

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

type pgAuditRepository struct {
	db *pgxpool.Pool
}

func NewAuditRepository(db *pgxpool.Pool) AuditRepository {
	return &pgAuditRepository{db: db}
}

func (r *pgAuditRepository) Write(ctx context.Context, event AuditEvent) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO mfa_audit_log (user_id, action, success, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, $5)
	`, event.UserID, event.Action, event.Success, event.IPAddress, event.UserAgent)
	return err
}
