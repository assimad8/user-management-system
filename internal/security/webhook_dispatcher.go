package security

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

// deliveryTask is one unit of work: "send this event to this
// subscription." Queued into a channel so Publish() never blocks the
// caller — the actual HTTP call happens on a background goroutine.
type deliveryTask struct {
	subscription *domain.WebhookSubscription
	event        domain.Event
}

// WebhookDispatcher implements usecase.EventPublisher. It queries which
// subscriptions want a given event, then queues an async delivery task
// for each one — Publish() itself returns almost instantly regardless
// of how slow or unreachable any subscriber's endpoint is.
type WebhookDispatcher struct {
	webhookRepo  usecase.WebhookRepository
	deliveryRepo usecase.WebhookDeliveryRepository
	idGen        usecase.IDGenerator
	httpClient   *http.Client
	queue        chan deliveryTask
}

const maxDeliveryAttempts = 3

func NewWebhookDispatcher(
	webhookRepo usecase.WebhookRepository,
	deliveryRepo usecase.WebhookDeliveryRepository,
	idGen usecase.IDGenerator,
	workerCount int,
) *WebhookDispatcher {
	d := &WebhookDispatcher{
		webhookRepo:  webhookRepo,
		deliveryRepo: deliveryRepo,
		idGen:        idGen,
		httpClient:   &http.Client{Timeout: 10 * time.Second},
		queue:        make(chan deliveryTask, 1000), // buffered — bursts of events don't block publishers
	}

	// Start a small pool of background workers that just pull tasks off
	// the queue and deliver them, forever, for the lifetime of the app.
	for i := 0; i < workerCount; i++ {
		go d.worker()
	}

	return d
}

// Publish looks up who's subscribed to this event and enqueues a
// delivery task for each. This is the ONLY method other usecases ever
// call — everything else here is this dispatcher's own internal
// plumbing, invisible to the rest of the app.
func (d *WebhookDispatcher) Publish(ctx context.Context, event domain.Event) {
	subs, err := d.webhookRepo.FindActiveSubscribers(ctx, event.Type)
	if err != nil {
		return // best-effort — a lookup failure shouldn't propagate back to the caller
	}

	for _, sub := range subs {
		select {
		case d.queue <- deliveryTask{subscription: sub, event: event}:
		default:
			// Queue is full (1000 pending deliveries) — drop rather than
			// block. This is a deliberate choice: webhook delivery is
			// best-effort, and blocking a real user request because a
			// backlog of webhook deliveries built up would be far worse
			// than occasionally dropping one under extreme load.
		}
	}
}

func (d *WebhookDispatcher) worker() {
	for task := range d.queue {
		d.deliver(task)
	}
}

func (d *WebhookDispatcher) deliver(task deliveryTask) {
	payload, err := json.Marshal(map[string]any{
		"event":     string(task.event.Type),
		"timestamp": task.event.OccurredAt.Unix(),
		"data":      task.event.Data,
	})
	if err != nil {
		return
	}

	signature := sign(payload, task.subscription.Secret)

	var lastStatusCode int
	var lastErr error

	for attempt := 1; attempt <= maxDeliveryAttempts; attempt++ {
		statusCode, err := d.attemptDelivery(task.subscription.URL, payload, signature)
		lastStatusCode, lastErr = statusCode, err

		success := err == nil && statusCode >= 200 && statusCode < 300

		d.logDelivery(task, string(payload), lastStatusCode, success, attempt, lastErr)

		if success {
			return
		}

		// Simple linear backoff between retries — not needed to be
		// sophisticated for this scale; the point is just "don't
		// hammer a failing endpoint instantly three times in a row."
		if attempt < maxDeliveryAttempts {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
	}
}

func (d *WebhookDispatcher) attemptDelivery(url string, payload []byte, signature string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	// The receiving system verifies this header to confirm the payload
	// genuinely came from us and wasn't tampered with in transit or
	// forged by a third party who merely knows the subscription's URL.
	req.Header.Set("X-Webhook-Signature", "sha256="+signature)

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	return resp.StatusCode, nil
}

func (d *WebhookDispatcher) logDelivery(task deliveryTask, payload string, statusCode int, success bool, attempt int, deliveryErr error) {
	errMsg := ""
	if deliveryErr != nil {
		errMsg = deliveryErr.Error()
	}
	_ = d.deliveryRepo.Save(context.Background(), &usecase.WebhookDeliveryLog{
		ID:             d.idGen.Generate(),
		SubscriptionID: task.subscription.ID,
		EventType:      string(task.event.Type),
		Payload:        payload,
		StatusCode:     statusCode,
		Success:        success,
		Attempt:        attempt,
		ErrorMessage:   errMsg,
	})
}

// sign computes an HMAC-SHA256 signature of the payload using the
// subscription's own secret — same signing principle as your JWTs,
// applied here so webhook RECEIVERS can verify authenticity, the
// mirror image of how your OWN server verifies incoming JWTs.
func sign(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
