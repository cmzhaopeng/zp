package handler

import (
	"encoding/json"
	"net/http"

	"github.com/cmzhaopeng/mfa-service/internal/domain/totp"
	"go.uber.org/zap"
)

type EnrollHandler struct {
	svc    *totp.Service
	logger *zap.Logger
}

func NewEnrollHandler(svc *totp.Service, logger *zap.Logger) *EnrollHandler {
	return &EnrollHandler{svc: svc, logger: logger}
}

func (h *EnrollHandler) Enroll(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("X-User-ID")
	if userID == "" {
		writeError(w, http.StatusBadRequest, "missing X-User-ID header")
		return
	}
	enrolled, err := h.svc.IsEnrolled(r.Context(), userID)
	if err != nil {
		h.logger.Error("check enrollment failed", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if enrolled {
		writeError(w, http.StatusConflict, "user already enrolled")
		return
	}
	result, err := h.svc.Enroll(r.Context(), userID)
	if err != nil {
		h.logger.Error("enroll failed", zap.String("user_id", userID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"secret": result.Secret, "uri": result.OTPURI})
}

func (h *EnrollHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("X-User-ID")
	if userID == "" {
		writeError(w, http.StatusBadRequest, "missing X-User-ID header")
		return
	}
	if err := h.svc.Revoke(r.Context(), userID); err != nil {
		writeError(w, http.StatusInternalServerError, "revoke failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
