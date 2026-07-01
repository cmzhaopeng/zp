package api

import (
	"context"
	"net/http"
	"time"

	"github.com/cmzhaopeng/mfa-service/internal/api/handler"
	"github.com/cmzhaopeng/mfa-service/internal/api/middleware"
	"github.com/cmzhaopeng/mfa-service/internal/config"
	"github.com/cmzhaopeng/mfa-service/internal/crypto"
	"github.com/cmzhaopeng/mfa-service/internal/domain/totp"
	"github.com/cmzhaopeng/mfa-service/internal/repository"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

func NewRouter(cfg *config.Config, logger *zap.Logger) (http.Handler, error) {
	db, err := pgxpool.New(context.Background(), cfg.DBDSN)
	if err != nil {
		return nil, err
	}
	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPass,
	})
	kms, err := crypto.NewLocalKMS(cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	secretRepo := repository.NewSecretRepository(db)
	replayRepo := repository.NewReplayRepository(rdb)
	auditRepo := repository.NewAuditRepository(db)
	totpCfg := crypto.DefaultTOTPConfig()
	totpCfg.Window = cfg.TOTPWindow
	totpSvc := totp.NewService(secretRepo, replayRepo, auditRepo, kms, totpCfg, cfg.AppName, logger)
	enrollH := handler.NewEnrollHandler(totpSvc, logger)
	verifyH := handler.NewVerifyHandler(totpSvc, logger)
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Recoverer)
	r.Use(chimw.Timeout(30 * time.Second))
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := db.Ping(r.Context()); err != nil {
			http.Error(w, "db not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Group(func(r chi.Router) {
		r.Use(middleware.APIKeyAuth(cfg.MasterKey))
		r.Use(middleware.RateLimit(rdb, 10, 5*time.Minute))
		r.Post("/v1/enroll", enrollH.Enroll)
		r.Delete("/v1/enroll", enrollH.Revoke)
		r.Post("/v1/verify", verifyH.Verify)
	})
	return r, nil
}
