package usecase

import (
	"context"
	"net/url"
	"time"

	"manage/internal/domain"
)

type CreateWebhookRequest struct {
	URL         string
	Events      []string
	Description string
}

type CreateWebhookResponse struct {
	ID     string
	Secret string // shown ONCE at creation, same principle as recovery codes
}

type UpdateWebhookRequest struct {
	ID          string
	URL         string
	Events      []string
	Description string
	IsActive    bool
}

type WebhookDetail struct {
	ID          string
	URL         string
	Events      []string
	Description string
	IsActive    bool
	CreatedAt   string
}

type ListWebhooksResponse struct {
	Webhooks []*WebhookDetail
	Total    int
}

type WebhookManagementUseCase struct {
	repo  WebhookRepository
	idGen IDGenerator
}

func NewWebhookManagementUseCase(repo WebhookRepository, idGen IDGenerator) *WebhookManagementUseCase {
	return &WebhookManagementUseCase{repo: repo, idGen: idGen}
}

func (uc *WebhookManagementUseCase) CreateWebhook(ctx context.Context, req CreateWebhookRequest) (*CreateWebhookResponse, error) {
	if err := validateWebhookURL(req.URL); err != nil {
		return nil, err
	}

	events, err := validateEvents(req.Events)
	if err != nil {
		return nil, err
	}

	secret := uc.idGen.Generate() + uc.idGen.Generate() // reusing the same high-entropy pattern as refresh tokens

	now := time.Now()
	sub := &domain.WebhookSubscription{
		ID: uc.idGen.Generate(), URL: req.URL, Secret: secret,
		Events: events, Description: req.Description, IsActive: true,
		CreatedAt: now, UpdatedAt: now,
	}

	if err := uc.repo.Save(ctx, sub); err != nil {
		return nil, err
	}

	return &CreateWebhookResponse{ID: sub.ID, Secret: secret}, nil
}

func (uc *WebhookManagementUseCase) ListWebhooks(ctx context.Context, limit, offset int) (*ListWebhooksResponse, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	subs, err := uc.repo.List(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	total, err := uc.repo.Count(ctx)
	if err != nil {
		return nil, err
	}

	details := make([]*WebhookDetail, 0, len(subs))
	for _, s := range subs {
		details = append(details, toWebhookDetail(s))
	}
	return &ListWebhooksResponse{Webhooks: details, Total: total}, nil
}

func (uc *WebhookManagementUseCase) UpdateWebhook(ctx context.Context, req UpdateWebhookRequest) error {
	sub, err := uc.repo.FindByID(ctx, req.ID)
	if err != nil {
		return err
	}

	if req.URL != "" {
		if err := validateWebhookURL(req.URL); err != nil {
			return err
		}
		sub.URL = req.URL
	}
	if len(req.Events) > 0 {
		events, err := validateEvents(req.Events)
		if err != nil {
			return err
		}
		sub.Events = events
	}
	sub.Description = req.Description
	sub.IsActive = req.IsActive
	sub.UpdatedAt = time.Now()

	return uc.repo.Update(ctx, sub)
}

func (uc *WebhookManagementUseCase) DeleteWebhook(ctx context.Context, id string) error {
	return uc.repo.Delete(ctx, id)
}

func validateWebhookURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return domain.ErrInvalidWebhookURL
	}
	return nil
}

func validateEvents(raw []string) ([]domain.EventType, error) {
	events := make([]domain.EventType, 0, len(raw))
	for _, e := range raw {
		et := domain.EventType(e)
		if !domain.IsValidEventType(et) {
			return nil, domain.ErrInvalidEventType
		}
		events = append(events, et)
	}
	return events, nil
}

func toWebhookDetail(s *domain.WebhookSubscription) *WebhookDetail {
	events := make([]string, len(s.Events))
	for i, e := range s.Events {
		events[i] = string(e)
	}
	return &WebhookDetail{
		ID: s.ID, URL: s.URL, Events: events, Description: s.Description,
		IsActive: s.IsActive, CreatedAt: s.CreatedAt.Format(timeFormat),
	}
}
