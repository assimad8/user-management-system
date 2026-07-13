package http

import (
	"encoding/json"
	"net/http"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type PasswordResetHandler struct {
	resetUC *usecase.PasswordResetUseCase
}

func NewPasswordResetHandler(resetUC *usecase.PasswordResetUseCase) *PasswordResetHandler {
	return &PasswordResetHandler{resetUC: resetUC}
}

func (h *PasswordResetHandler) RequestReset(w http.ResponseWriter, r *http.Request) {
	var req dto.RequestPasswordResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Errors from RequestReset are only ever infrastructure failures
	// (DB down, etc) — the "email doesn't exist" case returns nil on
	// purpose (see usecase). So on any error here, it's safe to still
	// show a generic message rather than leak internals.
	_ = h.resetUC.RequestReset(r.Context(), usecase.RequestPasswordResetRequest{Email: req.Email})

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "if an account with that email exists, a password reset link has been sent",
	})
}

func (h *PasswordResetHandler) ConfirmReset(w http.ResponseWriter, r *http.Request) {
	var req dto.ConfirmPasswordResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.resetUC.ConfirmReset(r.Context(), usecase.ConfirmPasswordResetRequest{
		Token:       req.Token,
		NewPassword: req.NewPassword,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "password has been reset successfully"})
}
