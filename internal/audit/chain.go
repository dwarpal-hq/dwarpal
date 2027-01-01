// Package audit writes append-only, hash-chained audit events. Each event's
// hash covers its content and the previous event's hash, so editing or
// deleting any past event breaks every hash after it.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// Log is the storage an audit chain appends to. Append must run build
// atomically with respect to other appends: build receives the current
// last event (nil when the log is empty) and returns the event to store.
type Log interface {
	Append(ctx context.Context, build func(last *domain.AuditEvent) (domain.AuditEvent, error)) (domain.AuditEvent, error)
}

// Chain is an AuditWriter that seals events into a hash chain.
type Chain struct {
	log Log
}

// NewChain returns a Chain writing to log.
func NewChain(log Log) *Chain { return &Chain{log: log} }

// Write seals e and appends it.
func (c *Chain) Write(ctx context.Context, e domain.AuditEvent) error {
	if e.Action == "" || e.Actor == "" {
		return fmt.Errorf("%w: audit event needs actor and action", domain.ErrInvalidArgument)
	}
	payload, err := normalize(e.Payload)
	if err != nil {
		return err
	}
	e.Payload = payload
	_, err = c.log.Append(ctx, func(last *domain.AuditEvent) (domain.AuditEvent, error) {
		e.Seq, e.PrevHash = 1, ""
		if last != nil {
			e.Seq, e.PrevHash = last.Seq+1, last.Hash
		}
		e.Time = e.Time.UTC().Truncate(time.Microsecond) // Postgres timestamp precision
		h, err := Hash(e)
		if err != nil {
			return domain.AuditEvent{}, err
		}
		e.Hash = h
		return e, nil
	})
	return err
}

// Hash computes an event's chain hash over every field except Hash.
func Hash(e domain.AuditEvent) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e) // map keys are sorted, so this is deterministic
	if err != nil {
		return "", fmt.Errorf("audit: encode event: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Verify checks that events form an unbroken chain starting at seq 1.
// It returns the seq of the first bad event in the error.
func Verify(events []domain.AuditEvent) error {
	prev := ""
	for i, e := range events {
		if e.Seq != uint64(i+1) {
			return fmt.Errorf("audit: event %d: expected seq %d", e.Seq, i+1)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("audit: event %d: prev_hash mismatch", e.Seq)
		}
		h, err := Hash(e)
		if err != nil {
			return err
		}
		if h != e.Hash {
			return fmt.Errorf("audit: event %d: hash mismatch", e.Seq)
		}
		prev = e.Hash
	}
	return nil
}

// normalize round-trips the payload through JSON so the hashed form equals
// the form a database returns (e.g. time.Time becomes an RFC 3339 string).
func normalize(p map[string]any) (map[string]any, error) {
	if p == nil {
		return nil, nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("audit: encode payload: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("audit: decode payload: %w", err)
	}
	return out, nil
}
