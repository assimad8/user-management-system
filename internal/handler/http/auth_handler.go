package http

import (
	"encoding/json"
	"errors"
	"log/slog"
	"manage/internal/domain"
	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
	"net/http"
)

type AuthHandler struct {
	registrationUC       *usecase.UserRegistrationUseCase
	authUC               *usecase.UserAuthenticationUseCase
	refreshUC            *usecase.TokenRefreshUseCase
	bootstrapUC          *usecase.AdminBootstrapUseCase
	verificationUC       *usecase.EmailVerificationUseCase
	resendVerificationUC *usecase.ResendVerificationUseCase
}

func NewAuthHandler(registrationUC *usecase.UserRegistrationUseCase, authUC *usecase.UserAuthenticationUseCase, refreshUC *usecase.TokenRefreshUseCase, bootstrapUC *usecase.AdminBootstrapUseCase, verificationUC *usecase.EmailVerificationUseCase, resendVerificationUC *usecase.ResendVerificationUseCase) *AuthHandler {
	return &AuthHandler{
		registrationUC:       registrationUC,
		authUC:               authUC,
		refreshUC:            refreshUC,
		bootstrapUC:          bootstrapUC,
		verificationUC:       verificationUC,
		resendVerificationUC: resendVerificationUC,
	}
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req dto.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.registrationUC.Execute(r.Context(), usecase.RegisterUserRequest{
		Email:     req.Email,
		Password:  req.Password,
		FirstName: req.FirstName,
		LastName:  req.LastName,
	})

	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, dto.RegisterResponse{
		UserID: result.UserID,
		Email:  result.Email,
	})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req dto.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.authUC.Execute(r.Context(), usecase.LoginRequest{
		Email:     req.Email,
		Password:  req.Password,
		UserAgent: r.UserAgent(),
		IPAddress: clientIP(r),
	})

	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dto.LoginResponse{
		AccessToken:       result.AccessToken,
		RefreshToken:      result.RefreshToken,
		UserID:            result.UserID,
		Email:             result.Email,
		RequiresTwoFactor: result.RequiresTwoFactor,
		LoginChallenge:    result.LoginChallenge,
	})
}
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req dto.RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.refreshUC.Execute(r.Context(), usecase.RefreshRequest{RefreshToken: req.RefreshToken, UserAgent: r.UserAgent(), IPAddress: clientIP(r)})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, dto.RefreshResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
	})
}
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var req dto.LogoutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.refreshUC.Logout(r.Context(), usecase.LogoutRequest{RefreshToken: req.RefreshToken}); err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (h *AuthHandler) BootstrapAdmin(w http.ResponseWriter, r *http.Request) {
	var req dto.BootstrapAdminRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.bootstrapUC.Execute(r.Context(), usecase.BootstrapAdminRequest{
		Email:      req.Email,
		Password:   req.Password,
		FirstName:  req.FirstName,
		LastName:   req.LastName,
		SetupToken: req.SetupToken,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, dto.BootstrapAdminResponse{
		UserID: result.UserID,
		Email:  result.Email,
	})
}

func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req dto.ConfirmEmailVerificationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.verificationUC.Confirm(r.Context(), usecase.ConfirmEmailVerificationRequest{Token: req.Token})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "email verified successfully"})
}

func (h *AuthHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	var req dto.ResendVerificationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	_ = h.resendVerificationUC.Execute(r.Context(), usecase.ResendVerificationRequest{Email: req.Email})

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "if an account with that email exists and is not yet verified, a verification email has been sent",
	})
}

func writeUseCaseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrUserAlreadyExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrUserNotActive):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrUserNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrInvalidEmail),
		errors.Is(err, domain.ErrPasswordTooShort),
		errors.Is(err, domain.ErrMissingName):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrInvalidRefreshToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrInvalidSetupToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrSetupAlreadyCompleted):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrInvalidResetToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrEmailNotVerified):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrInvalidVerificationToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrRoleAlreadyExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrRoleInUse), errors.Is(err, domain.ErrProtectedRole):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrRoleNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrAccountLocked):
		writeError(w, http.StatusLocked, err.Error()) // 423 Locked
	case errors.Is(err, domain.ErrCannotDeleteSelf):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrTwoFactorAlreadyEnabled),
		errors.Is(err, domain.ErrTwoFactorNotEnabled):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrInvalidTwoFactorCode),
		errors.Is(err, domain.ErrInvalidLoginChallenge):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrInvalidWebhookURL),
		errors.Is(err, domain.ErrInvalidEventType):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrWebhookNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		slog.Error("unhandled usecase error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}
