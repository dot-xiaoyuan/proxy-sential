package controlplane

import (
	"context"
	"sync"
)

// The durable source of truth remains enforcement_actions. This queue only
// wakes two workers; a full queue leaves the intent pending for the scheduler.
type actionDeliveryQueue struct {
	mu      sync.Mutex
	started bool
	closed  bool
	active  map[string]bool
	queue   chan actionDeliveryIntent
	deliver func(string, bool)
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

type actionDeliveryIntent struct {
	id     string
	revoke bool
}

func newActionDeliveryQueue(deliver func(string, bool)) *actionDeliveryQueue {
	ctx, cancel := context.WithCancel(context.Background())
	return &actionDeliveryQueue{active: make(map[string]bool), queue: make(chan actionDeliveryIntent, 128), deliver: deliver, ctx: ctx, cancel: cancel}
}

func (q *actionDeliveryQueue) close() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.closed = true
	cancel := q.cancel
	q.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	q.wg.Wait()
}

func (q *actionDeliveryQueue) submit(id string, revoke bool) bool {
	q.mu.Lock()
	if q.closed || (q.ctx != nil && q.ctx.Err() != nil) {
		q.mu.Unlock()
		return false
	}
	if !q.started {
		q.started = true
		for i := 0; i < 2; i++ {
			q.wg.Add(1)
			go func() {
				defer q.wg.Done()
				for {
					select {
					case <-q.ctx.Done():
						return
					case intent, ok := <-q.queue:
						if !ok {
							return
						}
						q.deliver(intent.id, intent.revoke)
						q.mu.Lock()
						delete(q.active, intent.id)
						q.mu.Unlock()
					}
				}
			}()
		}
	}
	defer q.mu.Unlock()
	if q.active[id] {
		return true
	}
	q.active[id] = true
	select {
	case q.queue <- actionDeliveryIntent{id, revoke}:
		return true
	default:
		delete(q.active, id)
		return false
	}
}

func (s *Server) enqueueActionDelivery(id string, revoke bool) {
	if s.actionDeliveries != nil {
		s.actionDeliveries.submit(id, revoke)
	}
}
