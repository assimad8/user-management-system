package dto

type CreateWebhookRequest struct {
	URL         string   `json:"url"`
	Events      []string `json:"events"`
	Description string   `json:"description"`
}

type CreateWebhookResponse struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

type UpdateWebhookRequest struct {
	URL         string   `json:"url"`
	Events      []string `json:"events"`
	Description string   `json:"description"`
	IsActive    bool     `json:"is_active"`
}

type WebhookResponse struct {
	ID          string   `json:"id"`
	URL         string   `json:"url"`
	Events      []string `json:"events"`
	Description string   `json:"description"`
	IsActive    bool     `json:"is_active"`
	CreatedAt   string   `json:"created_at"`
}
