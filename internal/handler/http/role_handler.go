package http

import (
	"encoding/json"
	"net/http"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type RoleHandler struct {
	roleUC *usecase.RoleManagementUseCase
}

func NewRoleHandler(roleUC *usecase.RoleManagementUseCase) *RoleHandler {
	return &RoleHandler{roleUC: roleUC}
}

func (h *RoleHandler) ListRoles(w http.ResponseWriter, r *http.Request) {
	result, err := h.roleUC.ListRoles(r.Context())
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	data := make([]dto.RoleResponse, len(result.Roles))
	for _, role := range result.Roles {
		data = append(data, h.toRoleResponse(role))
	}
	writeJSON(w, http.StatusOK, dto.PaginatedResponse[dto.RoleResponse]{
		Data:   data,
		Total:  result.Total,
		Limit:  result.Total,
		Offset: 0,
	})
}
func (h *RoleHandler) CreateRole(w http.ResponseWriter, r *http.Request) {
	var req dto.CreateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.roleUC.CreateRole(r.Context(), usecase.CreateRoleRequest{
		ID:          req.ID,
		Name:        req.Name,
		Description: req.Name,
		Permissions: req.Permissions,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":   result.ID,
		"name": result.Name,
	})
}
func (h *RoleHandler) UpdateRole(w http.ResponseWriter, r *http.Request) {
	roleID := r.PathValue("id")
	var req dto.UpdateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	err := h.roleUC.UpdateRole(r.Context(), usecase.UpdateRoleRequest{
		ID:          roleID,
		Description: req.Description,
		Permissions: req.Permissions,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "role upated",
	})
}
func (h *RoleHandler) DeleteRole(w http.ResponseWriter, r *http.Request) {
	roleID := r.PathValue("id")
	if err := h.roleUC.DeleteRole(r.Context(), roleID); err != nil {
		writeUseCaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "role deleted",
	})
}
func (h *RoleHandler) toRoleResponse(r *usecase.RoleDetail) dto.RoleResponse {
	return dto.RoleResponse{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Permissions: r.Permissions,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}
