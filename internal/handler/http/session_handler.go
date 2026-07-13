package http

import (
	"net/http"

	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
)

type SessionHandler struct {
	sessionUC *usecase.SessionManagementUseCase
}

func NewSessionHandler(sessionUC *usecase.SessionManagementUseCase) *SessionHandler {
	return &SessionHandler{sessionUC: sessionUC}
}

func (h *SessionHandler) ListSessions(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	sessions, err := h.sessionUC.ListActiveSessions(r.Context(), userID)
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	response := make([]dto.SessionResponse, 0, len(sessions))
	for _, s := range sessions {
		response = append(response, dto.SessionResponse{
			ID:        s.ID,
			UserAgent: s.UserAgent,
			IPAddress: s.IPAddress,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *SessionHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing authentication")
		return
	}

	sessionID := r.PathValue("id")

	err := h.sessionUC.RevokeSession(r.Context(), usecase.RevokeSessionRequest{
		UserID:    userID,
		SessionID: sessionID,
	})
	if err != nil {
		writeUseCaseError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "session revoked"})
}
