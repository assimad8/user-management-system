package http

import (
	"encoding/json"
	"net/http"
	"strconv"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type WebhookHandler struct {
	webhookUC *usecase.WebhookManagementUseCase
}

func NewWebhookHandler(webhookUC *usecase.WebhookManagementUseCase) *WebhookHandler {
	return &WebhookHandler{webhookUC: webhookUC}
}

func (h *WebhookHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req dto.CreateWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := h.webhookUC.CreateWebhook(r.Context(), usecase.CreateWebhookRequest{
		URL: req.URL, Events: req.Events, Description: req.Description,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, dto.CreateWebhookResponse{ID: result.ID, Secret: result.Secret})
}

func (h *WebhookHandler) List(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	result, err := h.webhookUC.ListWebhooks(r.Context(), limit, offset)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	data := make([]dto.WebhookResponse, 0, len(result.Webhooks))
	for _, wh := range result.Webhooks {
		data = append(data, dto.WebhookResponse{
			ID: wh.ID, URL: wh.URL, Events: wh.Events,
			Description: wh.Description, IsActive: wh.IsActive, CreatedAt: wh.CreatedAt,
		})
	}

	effectiveLimit := limit
	if effectiveLimit <= 0 || effectiveLimit > 100 {
		effectiveLimit = 20
	}

	writeJSON(w, http.StatusOK, dto.PaginatedResponse[dto.WebhookResponse]{
		Data: data, Total: result.Total, Limit: effectiveLimit, Offset: offset,
	})
}

func (h *WebhookHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req dto.UpdateWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.webhookUC.UpdateWebhook(r.Context(), usecase.UpdateWebhookRequest{
		ID: id, URL: req.URL, Events: req.Events,
		Description: req.Description, IsActive: req.IsActive,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "webhook updated"})
}

func (h *WebhookHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	if err := h.webhookUC.DeleteWebhook(r.Context(), id); err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "webhook deleted"})
}
