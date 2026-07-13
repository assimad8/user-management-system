package postgres

import (
	"context"
	"database/sql"

	"manage/internal/usecase"
)

type WebhookDeliveryRepository struct {
	db *sql.DB
}

func NewWebhookDeliveryRepository(db *sql.DB) *WebhookDeliveryRepository {
	return &WebhookDeliveryRepository{db: db}
}

func (r *WebhookDeliveryRepository) Save(ctx context.Context, log *usecase.WebhookDeliveryLog) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO webhook_deliveries (id, subscription_id, event_type, payload, status_code, success, attempt, error_message)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, log.ID, log.SubscriptionID, log.EventType, log.Payload, log.StatusCode, log.Success, log.Attempt, log.ErrorMessage)
	return err
}

func (r *WebhookDeliveryRepository) ListForSubscription(ctx context.Context, subscriptionID string, limit int) ([]*usecase.WebhookDeliveryLog, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, subscription_id, event_type, payload, status_code, success, attempt, error_message
		FROM webhook_deliveries WHERE subscription_id = $1 ORDER BY created_at DESC LIMIT $2
	`, subscriptionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []*usecase.WebhookDeliveryLog
	for rows.Next() {
		var l usecase.WebhookDeliveryLog
		var statusCode sql.NullInt32
		var errMsg sql.NullString
		if err := rows.Scan(&l.ID, &l.SubscriptionID, &l.EventType, &l.Payload, &statusCode, &l.Success, &l.Attempt, &errMsg); err != nil {
			return nil, err
		}
		l.StatusCode = int(statusCode.Int32)
		l.ErrorMessage = errMsg.String
		logs = append(logs, &l)
	}
	return logs, rows.Err()
}
