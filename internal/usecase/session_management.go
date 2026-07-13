package usecase

import (
	"context"
	"manage/internal/domain"
)

type SessionSummary struct {
	ID        string
	UserAgent string
	IPAddress string
	CreatedAt string
	ExpiresAt string
}

type RevokeSessionRequest struct {
	UserID    string
	SessionID string
}

type SessionManagementUseCase struct {
	refreshTokenRepo RefreshTokenRepository
}

func NewSessionManagementUseCase(
	refreshTokenRepo RefreshTokenRepository,
) *SessionManagementUseCase {
	return &SessionManagementUseCase{
		refreshTokenRepo: refreshTokenRepo,
	}
}

func (uc *SessionManagementUseCase) ListActiveSessions(ctx context.Context, userID string) ([]*SessionSummary, error) {
	tokens, err := uc.refreshTokenRepo.ListActiveForUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	summaries := make([]*SessionSummary, 0, len(tokens))
	for _, t := range tokens {
		summaries = append(summaries, &SessionSummary{
			ID:        t.ID,
			UserAgent: t.UserAgent,
			IPAddress: t.IPAddress,
			CreatedAt: t.CreatedAt.Format(timeFormat),
			ExpiresAt: t.ExpiresAt.Format(timeFormat),
		})
	}
	return summaries, nil
}

// RevokeSession lets a user kill ONE specific session (e.g. "log out
// that old phone I lost") rather than everything at once. We look the
// session up first specifically to check ownership — without this,
// any authenticated user could pass an arbitrary session ID belonging
// to someone else and revoke it, which would be a serious authorization
// bug (an IDOR — insecure direct object reference).
func (uc *SessionManagementUseCase) RevokeSession(ctx context.Context, req RevokeSessionRequest) error {
	tokens, err := uc.refreshTokenRepo.ListActiveForUser(ctx, req.UserID)
	if err != nil {
		return err
	}

	found := false
	for _, t := range tokens {
		if t.ID == req.SessionID {
			found = true
			break
		}
	}
	if !found {
		return domain.ErrInvalidRefreshToken // reuse this — "not found or not yours" either way
	}

	return uc.refreshTokenRepo.Revoke(ctx, req.SessionID)
}
