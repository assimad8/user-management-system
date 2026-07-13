package http

import (
	"encoding/json"
	"net/http"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type TwoFactorHandler struct {
	setupUC *usecase.TwoFactorSetupUseCase
	loginUC *usecase.TwoFactorLoginUseCase
}

func NewTwoFactorHandler(setupUC *usecase.TwoFactorSetupUseCase, loginUC *usecase.TwoFactorLoginUseCase) *TwoFactorHandler {
	return &TwoFactorHandler{setupUC: setupUC, loginUC: loginUC}
}

func (h *TwoFactorHandler) Setup(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	result, err := h.setupUC.Setup(r.Context(), userID)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, dto.SetupTwoFactorResponse{
		Secret: result.Secret, ProvisioningURI: result.ProvisioningURI,
	})
}

func (h *TwoFactorHandler) Confirm(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	var req dto.ConfirmTwoFactorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.setupUC.Confirm(r.Context(), usecase.ConfirmTwoFactorRequest{UserID: userID, Code: req.Code})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, dto.ConfirmTwoFactorResponse{RecoveryCodes: result.RecoveryCodes})
}

func (h *TwoFactorHandler) Disable(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	var req dto.DisableTwoFactorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.setupUC.Disable(r.Context(), usecase.DisableTwoFactorRequest{
		UserID: userID, CurrentPassword: req.CurrentPassword, Code: req.Code,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "two-factor authentication disabled"})
}

func (h *TwoFactorHandler) CompleteLogin(w http.ResponseWriter, r *http.Request) {
	var req dto.CompleteTwoFactorLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.loginUC.Complete(r.Context(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: req.LoginChallenge, Code: req.Code,
		UserAgent: r.UserAgent(), IPAddress: clientIP(r),
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, dto.LoginResponse{
		AccessToken: result.AccessToken, RefreshToken: result.RefreshToken,
		UserID: result.UserID, Email: result.Email,
	})
}
