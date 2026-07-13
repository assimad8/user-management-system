package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lib/pq"
	"manage/internal/domain"
)

type WebhookRepository struct {
	db *sql.DB
}

func NewWebhookRepository(db *sql.DB) *WebhookRepository {
	return &WebhookRepository{db: db}
}

func (r *WebhookRepository) Save(ctx context.Context, sub *domain.WebhookSubscription) error {
	events := eventsToStrings(sub.Events)
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO webhook_subscriptions (id, url, secret, events, description, is_active, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, sub.ID, sub.URL, sub.Secret, pq.Array(events), sub.Description, sub.IsActive, sub.CreatedAt, sub.UpdatedAt)
	return err
}

func (r *WebhookRepository) FindByID(ctx context.Context, id string) (*domain.WebhookSubscription, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, url, secret, events, description, is_active, created_at, updated_at
		FROM webhook_subscriptions WHERE id = $1
	`, id)
	return scanWebhook(row)
}

func (r *WebhookRepository) Update(ctx context.Context, sub *domain.WebhookSubscription) error {
	events := eventsToStrings(sub.Events)
	result, err := r.db.ExecContext(ctx, `
		UPDATE webhook_subscriptions
		SET url = $1, events = $2, description = $3, is_active = $4, updated_at = $5
		WHERE id = $6
	`, sub.URL, pq.Array(events), sub.Description, sub.IsActive, sub.UpdatedAt, sub.ID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return domain.ErrWebhookNotFound
	}
	return nil
}

func (r *WebhookRepository) Delete(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `DELETE FROM webhook_subscriptions WHERE id = $1`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return domain.ErrWebhookNotFound
	}
	return nil
}

func (r *WebhookRepository) List(ctx context.Context, limit, offset int) ([]*domain.WebhookSubscription, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, url, secret, events, description, is_active, created_at, updated_at
		FROM webhook_subscriptions ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanWebhookRows(rows)
}

func (r *WebhookRepository) Count(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhook_subscriptions`).Scan(&count)
	return count, err
}

// FindActiveSubscribers uses Postgres's array containment operator
// (@>) to filter at the database level for subscriptions whose events
// array contains the one we're dispatching — avoids loading every
// subscription into memory just to filter in Go.
func (r *WebhookRepository) FindActiveSubscribers(ctx context.Context, event domain.EventType) ([]*domain.WebhookSubscription, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, url, secret, events, description, is_active, created_at, updated_at
		FROM webhook_subscriptions
		WHERE is_active = true AND events @> ARRAY[$1]::text[]
	`, string(event))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanWebhookRows(rows)
}

func scanWebhook(row *sql.Row) (*domain.WebhookSubscription, error) {
	var w domain.WebhookSubscription
	var events []string
	err := row.Scan(&w.ID, &w.URL, &w.Secret, pq.Array(&events), &w.Description, &w.IsActive, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrWebhookNotFound
	}
	if err != nil {
		return nil, err
	}
	w.Events = stringsToEvents(events)
	return &w, nil
}

func scanWebhookRows(rows *sql.Rows) ([]*domain.WebhookSubscription, error) {
	var subs []*domain.WebhookSubscription
	for rows.Next() {
		var w domain.WebhookSubscription
		var events []string
		if err := rows.Scan(&w.ID, &w.URL, &w.Secret, pq.Array(&events), &w.Description, &w.IsActive, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		w.Events = stringsToEvents(events)
		subs = append(subs, &w)
	}
	return subs, rows.Err()
}

func eventsToStrings(events []domain.EventType) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = string(e)
	}
	return out
}

func stringsToEvents(strs []string) []domain.EventType {
	out := make([]domain.EventType, len(strs))
	for i, s := range strs {
		out[i] = domain.EventType(s)
	}
	return out
}
