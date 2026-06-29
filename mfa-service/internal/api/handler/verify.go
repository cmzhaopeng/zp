package handler

import (
	"encoding/json"
	"net/http"

	"github.com/cmzhaopeng/mfa-service/internal/domain/totp"
	"go.uber.org/zap"
)

type VerifyHandler struct {
	svc    *totp.Service
	logger *zap.Logger
}

func NewVerifyHandler(svc *totp.Service, logger *zap.Logger) *VerifyHandler {
	return &VerifyHandler{svc: svc, logger: logger}
}

type verifyRequest struct {
	Code string `json:"code"`
}

func (h *VerifyHandler) Verify(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("X-User-ID")
	if userID == "" {
		writeError(w, http.StatusBadRequest, "missing X-User-ID header")
		return
	}
	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Code) != 6 {
		writeError(w, http.StatusBadRequest, "code must be 6 digits")
		return
	}
	ipAddr := r.RemoteAddr
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ipAddr = xff
	}
	ok, err := h.svc.Verify(r.Context(), userID, req.Code, ipAddr, r.UserAgent())
	if err != nil {
		h.logger.Error("verify error", zap.String("user_id", userID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "verification failed")
		return
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"valid": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true})
}
