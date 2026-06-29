package totp

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"time"

	"github.com/cmzhaopeng/mfa-service/internal/crypto"
	"github.com/cmzhaopeng/mfa-service/internal/repository"
	"go.uber.org/zap"
)

type Service struct {
	secretRepo repository.SecretRepository
	replayRepo repository.ReplayRepository
	auditRepo  repository.AuditRepository
	kms        crypto.KMS
	cfg        crypto.TOTPConfig
	appName    string
	logger     *zap.Logger
}

func NewService(
	secretRepo repository.SecretRepository,
	replayRepo repository.ReplayRepository,
	auditRepo repository.AuditRepository,
	kms crypto.KMS,
	cfg crypto.TOTPConfig,
	appName string,
	logger *zap.Logger,
) *Service {
	return &Service{
		secretRepo: secretRepo,
		replayRepo: replayRepo,
		auditRepo:  auditRepo,
		kms:        kms,
		cfg:        cfg,
		appName:    appName,
		logger:     logger,
	}
}

type EnrollResult struct {
	Secret string
	OTPURI string
}

func (s *Service) Enroll(ctx context.Context, userID string) (*EnrollResult, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("entropy failure: %w", err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	encrypted, err := s.kms.Encrypt([]byte(secret))
	if err != nil {
		return nil, fmt.Errorf("kms encrypt: %w", err)
	}
	if err := s.secretRepo.Save(ctx, userID, encrypted); err != nil {
		return nil, fmt.Errorf("save secret: %w", err)
	}
	uri := fmt.Sprintf(
		"otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA256&digits=%d&period=%d",
		s.appName, userID, secret, s.appName, s.cfg.Digits, s.cfg.Period,
	)
	s.auditRepo.Write(ctx, repository.AuditEvent{UserID: userID, Action: "ENROLL", Success: true})
	s.logger.Info("user enrolled MFA", zap.String("user_id", userID))
	return &EnrollResult{Secret: secret, OTPURI: uri}, nil
}

func (s *Service) Verify(ctx context.Context, userID, code, ipAddr, userAgent string) (bool, error) {
	encrypted, err := s.secretRepo.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	secretBytes, err := s.kms.Decrypt(encrypted)
	if err != nil {
		return false, fmt.Errorf("kms decrypt: %w", err)
	}
	T := time.Now().Unix() / int64(s.cfg.Period)
	replayKey := fmt.Sprintf("%s:%s:%d", userID, code, T)
	if used, _ := s.replayRepo.IsUsed(ctx, replayKey); used {
		s.auditRepo.Write(ctx, repository.AuditEvent{
			UserID: userID, Action: "VERIFY_REPLAY", Success: false,
			IPAddress: ipAddr, UserAgent: userAgent,
		})
		return false, nil
	}
	ok, err := crypto.VerifyTOTP(string(secretBytes), code, s.cfg)
	if err != nil {
		return false, err
	}
	if ok {
		s.replayRepo.MarkUsed(ctx, replayKey, time.Duration(s.cfg.Period*3)*time.Second)
	}
	s.auditRepo.Write(ctx, repository.AuditEvent{
		UserID: userID, Action: "VERIFY", Success: ok,
		IPAddress: ipAddr, UserAgent: userAgent,
	})
	return ok, nil
}

func (s *Service) Revoke(ctx context.Context, userID string) error {
	if err := s.secretRepo.Revoke(ctx, userID); err != nil {
		return err
	}
	s.auditRepo.Write(ctx, repository.AuditEvent{UserID: userID, Action: "REVOKE", Success: true})
	s.logger.Info("MFA revoked", zap.String("user_id", userID))
	return nil
}

func (s *Service) IsEnrolled(ctx context.Context, userID string) (bool, error) {
	return s.secretRepo.Exists(ctx, userID)
}
