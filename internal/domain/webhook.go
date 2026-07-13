package domain

import (
	"slices"
	"time"
)

// EnventType is a typed string so event names are compiler-checked
// wherever they're referenced, same reasoning as Permission.
type EventType string

const (
	EventUserRegistered  EventType = "user.registered"
	EventUserVerified    EventType = "user.verified"
	EventUserActivated   EventType = "user.activated"
	EventUserDeactivated EventType = "user.deactivated"
	EventUserDeleted     EventType = "user.deleted"
	EventUserRoleChanged EventType = "user.role_changed"
	EventUserLoggedIn    EventType = "user.logged_in"
	EventPasswordChenged EventType = "user.password_changed"
)

// AllEventTypes is used to validate subscription requests - an admin
// registering a webhook can only subscribe to events that actually
// exists.
var AllEventTypes = []EventType{
	EventUserRegistered,
	EventUserVerified,
	EventUserActivated,
	EventUserDeactivated,
	EventUserDeleted,
	EventUserRoleChanged,
	EventUserLoggedIn,
	EventPasswordChenged,
}

func IsValidEventType(e EventType) bool {
	return slices.Contains(AllEventTypes, e)
}

// WebhookSubscription is what an external system registers: a URL
// to call, a secret used to sign deliveries, and which events they
// want.
type WebhookSubscription struct {
	ID          string
	URL         string
	Secret      string
	Events      []EventType
	Description string
	IsActive    bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Subscribes reports whether this subscription wants a given
// event - the one business rule this entity owns.
func (w *WebhookSubscription) Subscribes(event EventType) bool {
	if !w.IsActive {
		return false
	}
	return slices.Contains(w.Events, event)
}

// Event is a single occurrence of something happening in the system,
// about to be delivered to subscribers. Data is a generic map so
// different event types can carry different payload shapes without
// needing a new Go type per event
type Event struct {
	Type       EventType
	Data       map[string]any
	OccurredAt time.Time
}
