package memory

import (
	"context"
	"sync"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// AuditLog is an in-memory, append-only audit.Log.
type AuditLog struct {
	mu     sync.Mutex
	events []domain.AuditEvent
}

// NewAuditLog returns an empty log.
func NewAuditLog() *AuditLog { return &AuditLog{} }

// Append runs build under the lock and stores its result.
func (l *AuditLog) Append(_ context.Context, build func(last *domain.AuditEvent) (domain.AuditEvent, error)) (domain.AuditEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var last *domain.AuditEvent
	if n := len(l.events); n > 0 {
		e := l.events[n-1]
		last = &e
	}
	e, err := build(last)
	if err != nil {
		return domain.AuditEvent{}, err
	}
	l.events = append(l.events, e)
	return e, nil
}

// Events returns a copy of all events in order.
func (l *AuditLog) Events(_ context.Context) ([]domain.AuditEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]domain.AuditEvent(nil), l.events...), nil
}
