package audit_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/audit"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
	"github.com/dwarpal-hq/dwarpal/internal/store/memory"
)

func write(t *testing.T, n int) []domain.AuditEvent {
	t.Helper()
	ctx := context.Background()
	log := memory.NewAuditLog()
	c := audit.NewChain(log)
	for i := 0; i < n; i++ {
		err := c.Write(ctx, domain.AuditEvent{Time: time.Unix(int64(i), 0), Actor: "alice", Action: "grant.created", Target: "g", Payload: map[string]any{"i": i, "at": time.Unix(0, 0)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	events, _ := log.Events(ctx)
	return events
}

func TestChainVerifies(t *testing.T) {
	events := write(t, 5)
	if err := audit.Verify(events); err != nil {
		t.Fatal(err)
	}
	if events[0].PrevHash != "" || events[1].PrevHash != events[0].Hash {
		t.Fatal("events are not linked")
	}
}

func TestTamperingIsDetected(t *testing.T) {
	tamper := map[string]func([]domain.AuditEvent) []domain.AuditEvent{
		"edit actor":   func(e []domain.AuditEvent) []domain.AuditEvent { e[2].Actor = "mallory"; return e },
		"edit payload": func(e []domain.AuditEvent) []domain.AuditEvent { e[1].Payload["i"] = 99.0; return e },
		"delete event": func(e []domain.AuditEvent) []domain.AuditEvent { return append(e[:2], e[3:]...) },
		"reorder":      func(e []domain.AuditEvent) []domain.AuditEvent { e[1], e[2] = e[2], e[1]; return e },
		"rehash one": func(e []domain.AuditEvent) []domain.AuditEvent {
			e[2].Actor = "m"
			e[2].Hash, _ = audit.Hash(e[2])
			return e
		},
	}
	for name, fn := range tamper {
		t.Run(name, func(t *testing.T) {
			if err := audit.Verify(fn(write(t, 5))); err == nil {
				t.Fatal("tampering not detected")
			}
		})
	}
}

func TestConcurrentWritesKeepChain(t *testing.T) {
	ctx := context.Background()
	log := memory.NewAuditLog()
	c := audit.NewChain(log)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Write(ctx, domain.AuditEvent{Actor: "a", Action: "x"})
		}()
	}
	wg.Wait()
	events, _ := log.Events(ctx)
	if len(events) != 50 {
		t.Fatalf("got %d events", len(events))
	}
	if err := audit.Verify(events); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsEventsWithoutActorOrAction(t *testing.T) {
	c := audit.NewChain(memory.NewAuditLog())
	if err := c.Write(context.Background(), domain.AuditEvent{Action: "x"}); err == nil {
		t.Fatal("want error")
	}
}
