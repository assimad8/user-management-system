package http

import (
	"encoding/json"
	"net/http"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type UserHandler struct {
	profileUC        *usecase.UserProfileUseCase
	changePasswordUC *usecase.ChangePasswordUseCase
	deleteAccountUC  *usecase.SelfAccountDeletionUseCase
}

func NewUserHandler(profileUC *usecase.UserProfileUseCase, changePasswordUC *usecase.ChangePasswordUseCase, deleteAccountUC *usecase.SelfAccountDeletionUseCase) *UserHandler {
	return &UserHandler{
		profileUC:        profileUC,
		changePasswordUC: changePasswordUC,
		deleteAccountUC:  deleteAccountUC,
	}
}

func (h *UserHandler) GetProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	profile, err := h.profileUC.GetProfile(r.Context(), usecase.GetUserProfileRequest{
		UserID: userID,
	})
	if err != nil {
		writeUseCaseError(w, err)
	}
	writeJSON(w, http.StatusOK, toProfileResponse(profile))
}

func (h *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	var req dto.UpdateUserProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.profileUC.UpdateProfile(r.Context(), usecase.UpdateUserProfileRequest{
		UserId:    userID,
		FirstName: req.FirstName,
		LastName:  req.LastName,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	profile, err := h.profileUC.GetProfile(r.Context(), usecase.GetUserProfileRequest{UserID: userID})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toProfileResponse(profile))
}

// toProfileResponse converts the usecase read-model into the wire DTO
// the only place these two shapes are stitched together
func toProfileResponse(p *usecase.UserProfile) dto.UserProfileResponse {
	return dto.UserProfileResponse{
		ID:          p.ID,
		Email:       p.Email,
		FirstName:   p.FirstName,
		LastName:    p.LastName,
		FullName:    p.FullName,
		IsActive:    p.IsActive,
		Role:        p.Role,
		CreatedAt:   p.CreatedAt,
		UpdatedAt:   p.UpdatedAt,
		LastLoginAt: p.LastLoginAt,
	}
}

func (h *UserHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	var req dto.ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.changePasswordUC.Execute(r.Context(), usecase.ChangePasswordRequest{
		UserID:          userID,
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "password changed successfully, all sessions have been logged out",
	})
}
func (h *UserHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	userId, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusBadRequest, "missing authentication")
		return
	}

	var req dto.DeleteOwnAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.deleteAccountUC.Execute(r.Context(), usecase.DeleteOwnAccountRequest{
		UserID:          userId,
		CurrentPassword: req.CurrentPassword,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "account deleted",
	})
}
