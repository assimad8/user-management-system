package usecase

import "context"

type ListAuditLogsRequest struct {
	Limit  int
	Offset int
}

// AuditLogQueryUseCase is read-only and deliberately separate from
// AdminUserManagementUseCase — writing audit entries is a side effect
// of OTHER actions, but reading them back is its own capability with
// its own permission (audit:read), so it gets its own usecase.
type AuditLogQueryUseCase struct {
	repo AuditLogRepository
}

func NewAuditLogQueryUseCase(repo AuditLogRepository) *AuditLogQueryUseCase {
	return &AuditLogQueryUseCase{repo: repo}
}

type ListAuditLogsResponse struct {
	Entries []*AuditLogEntry
	Total   int
}

func (uc *AuditLogQueryUseCase) List(ctx context.Context, req ListAuditLogsRequest) (*ListAuditLogsResponse, error) {
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	entries, err := uc.repo.List(ctx, limit, req.Offset)
	if err != nil {
		return nil, err
	}
	total, err := uc.repo.Count(ctx)
	if err != nil {
		return nil, err
	}

	return &ListAuditLogsResponse{
		Entries: entries,
		Total:   total,
	}, nil
}
