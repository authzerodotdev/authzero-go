package authzero

import (
	"context"
	"sync"
	"time"
)

const cleanAt = 1024

type SeenStore interface {
	Add(ctx context.Context, id string, until time.Time) (fresh bool, err error)
	Remove(ctx context.Context, id string) error
}

type MemoryStore struct {
	now   func() time.Time
	mu    sync.Mutex
	until map[string]time.Time
	clean int
}

func NewMemoryStore(now func() time.Time) *MemoryStore {
	return &MemoryStore{now: clockOr(now), until: map[string]time.Time{}, clean: cleanAt}
}

func (s *MemoryStore) Add(_ context.Context, id string, until time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if end, ok := s.until[id]; ok && now.Before(end) {
		return false, nil
	}
	if len(s.until) >= s.clean {
		for k, end := range s.until {
			if !now.Before(end) {
				delete(s.until, k)
			}
		}
		s.clean = max(cleanAt, 2*len(s.until))
	}
	s.until[id] = until
	return true, nil
}

func (s *MemoryStore) Remove(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.until, id)
	return nil
}
