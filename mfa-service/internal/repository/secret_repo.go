package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

type pgSecretRepository struct {
	db *pgxpool.Pool
}

func NewSecretRepository(db *pgxpool.Pool) SecretRepository {
	return &pgSecretRepository{db: db}
}

func (r *pgSecretRepository) Save(ctx context.Context, userID, encryptedSecret string) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO mfa_secrets (user_id, secret_enc)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE
		SET secret_enc = $2, updated_at = NOW(), revoked_at = NULL
	`, userID, encryptedSecret)
	return err
}

func (r *pgSecretRepository) Get(ctx context.Context, userID string) (string, error) {
	var secret string
	err := r.db.QueryRow(ctx, `
		SELECT secret_enc FROM mfa_secrets
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID).Scan(&secret)
	if err != nil {
		return "", errors.New("mfa not enrolled or revoked")
	}
	return secret, nil
}

func (r *pgSecretRepository) Revoke(ctx context.Context, userID string) error {
	_, err := r.db.Exec(ctx, `
		UPDATE mfa_secrets SET revoked_at = NOW()
		WHERE user_id = $1
	`, userID)
	return err
}

func (r *pgSecretRepository) Exists(ctx context.Context, userID string) (bool, error) {
	var count int
	err := r.db.QueryRow(ctx, `
		SELECT COUNT(*) FROM mfa_secrets
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID).Scan(&count)
	return count > 0, err
}
