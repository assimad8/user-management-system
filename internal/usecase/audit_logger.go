package usecase

import "context"

// auditLogger implements AuditLogger on top of an AuditLogRepository +
// IDGenerator. It's unexported and only constructed via NewAuditLogger —
// other usecases depend on the AuditLogger interface, never this
// concrete type, so it could be swapped for something else (e.g. one
// that also emits to an external SIEM) without touching any caller.
type auditLogger struct {
	repo  AuditLogRepository
	idGen IDGenerator
}

func NewAuditLogger(repo AuditLogRepository, idGen IDGenerator) AuditLogger {
	return &auditLogger{repo: repo, idGen: idGen}
}

func (l *auditLogger) Record(ctx context.Context, actorID, actorEmail, action, targetID, targetType, details string) error {
	entry := &AuditLogEntry{
		ID:         l.idGen.Generate(),
		ActorID:    actorID,
		ActorEmail: actorEmail,
		Action:     action,
		TargetID:   targetID,
		TargetType: targetType,
		Details:    details,
	}
	return l.repo.Save(ctx, entry)
}
