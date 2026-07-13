package http

import (
	"encoding/json"
	"net/http"
	"strconv"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type AdminHandler struct {
	adminUC    *usecase.AdminUserManagementUseCase
	auditLogUC *usecase.AuditLogQueryUseCase
}

func NewAdminHandler(adminUC *usecase.AdminUserManagementUseCase, auditLogUC *usecase.AuditLogQueryUseCase) *AdminHandler {
	return &AdminHandler{adminUC: adminUC, auditLogUC: auditLogUC}
}

func (h *AdminHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	req := usecase.ListUsersRequest{
		Limit:  limit,
		Offset: offset,
		RoleID: r.URL.Query().Get("role_id"),
		Search: r.URL.Query().Get("search"),
	}

	// is_active is optional and tri-state (unset / true / false) — only
	// set the pointer if the query param was actually present, so
	// "no filter" and "filter for inactive" are distinguishable.
	if activeParam := r.URL.Query().Get("is_active"); activeParam != "" {
		isActive := activeParam == "true"
		req.IsActive = &isActive
	}

	result, err := h.adminUC.ListUsers(r.Context(), req)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	data := make([]dto.AdminUserSummaryResponse, 0, len(result.Users))
	for _, u := range result.Users {
		data = append(data, dto.AdminUserSummaryResponse{
			ID: u.ID, Email: u.Email, FullName: u.FullName, Role: u.Role,
			IsActive: u.IsActive, CreatedAt: u.CreatedAt,
		})
	}
	effectiveLimit := limit
	if effectiveLimit <= 0 || effectiveLimit > 100 {
		effectiveLimit = 20
	}
	writeJSON(w, http.StatusOK, dto.PaginatedResponse[dto.AdminUserSummaryResponse]{
		Data:   data,
		Total:  result.Total,
		Limit:  effectiveLimit,
		Offset: offset,
	})
}

// GetUser returns full detail for one user — the "R" of CRUD that was
// previously missing (only the list endpoint existed before this).
func (h *AdminHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")

	user, err := h.adminUC.GetUser(r.Context(), targetID)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, toAdminUserDetailResponse(user))
}

func (h *AdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())

	var req dto.CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.adminUC.CreateUser(r.Context(), usecase.CreateUserRequest{
		Email: req.Email, Password: req.Password, FirstName: req.FirstName,
		LastName: req.LastName, RoleID: req.RoleID, ActorID: actorID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, dto.CreateUserResponse{UserID: result.UserID, Email: result.Email})
}

// UpdateUser is the general "edit arbitrary allowed fields" endpoint —
// only fields present in dto.UpdateUserRequest can ever be touched;
// there is no code path from an HTTP request body to ID, CreatedAt,
// PasswordHash, or lockout state.
func (h *AdminHandler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())
	targetID := r.PathValue("id")

	var req dto.UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.adminUC.UpdateUserFields(r.Context(), usecase.UpdateUserFieldsRequest{
		TargetUserID:  targetID,
		ActorID:       actorID,
		Email:         req.Email,
		FirstName:     req.FirstName,
		LastName:      req.LastName,
		RoleID:        req.RoleID,
		IsActive:      req.IsActive,
		EmailVerified: req.EmailVerified,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	user, err := h.adminUC.GetUser(r.Context(), targetID)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAdminUserDetailResponse(user))
}

func (h *AdminHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())
	targetID := r.PathValue("id")

	err := h.adminUC.DeleteUser(r.Context(), usecase.DeleteUserRequest{
		TargetUserID: targetID,
		ActorID:      actorID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "user deleted"})
}

func (h *AdminHandler) DeactivateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())
	err := h.adminUC.DeactivateUser(r.Context(), usecase.DeactivateUserRequest{
		TargetUserID: r.PathValue("id"), ActorID: actorID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deactivated"})
}

func (h *AdminHandler) ActivateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())
	err := h.adminUC.ActivateUser(r.Context(), usecase.ActivateUserRequest{
		TargetUserID: r.PathValue("id"), ActorID: actorID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "activated"})
}

func (h *AdminHandler) ChangeUserRole(w http.ResponseWriter, r *http.Request) {
	actorID, _ := UserIDFromContext(r.Context())
	targetID := r.PathValue("id")

	var req dto.ChangeUserRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.adminUC.ChangeUserRole(r.Context(), usecase.ChangeUserRoleRequest{
		UserID: targetID, RoleID: req.RoleID, ActorID: actorID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "role updated"})
}

func (h *AdminHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	result, err := h.auditLogUC.List(r.Context(), usecase.ListAuditLogsRequest{Limit: limit, Offset: offset})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	data := make([]dto.AuditLogEntryResponse, 0, len(result.Entries))
	for _, e := range result.Entries {
		data = append(data, dto.AuditLogEntryResponse{
			ID: e.ID, ActorID: e.ActorID, ActorEmail: e.ActorEmail, Action: e.Action,
			TargetID: e.TargetID, TargetType: e.TargetType, Details: e.Details,
			CreatedAt: e.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	effectiveLimit := limit
	if effectiveLimit <= 0 || effectiveLimit > 100 {
		effectiveLimit = 50
	}
	writeJSON(w, http.StatusOK, dto.PaginatedResponse[dto.AuditLogEntryResponse]{
		Data:   data,
		Total:  result.Total,
		Limit:  effectiveLimit,
		Offset: offset,
	})
}

func toAdminUserDetailResponse(u *usecase.AdminUserDetail) dto.AdminUserDetailResponse {
	return dto.AdminUserDetailResponse{
		ID: u.ID, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName,
		Role: u.Role, RoleID: u.RoleID, IsActive: u.IsActive, EmailVerified: u.EmailVerified,
		FailedLoginAttempts: u.FailedLoginAttempts, IsLocked: u.IsLocked,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, LastLoginAt: u.LastLoginAt,
	}
}
