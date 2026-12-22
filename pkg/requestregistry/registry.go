/*
Copyright 2021 KubeCube Authors
SPDX-License-Identifier: LicenseRef-MITC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

Claude Restriction: The Software, in whole or in part, may not be used,
directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
product, or service (including Claude, Claude Code, Claude.ai, and the
Anthropic API), including for training, fine-tuning, evaluation, inference,
code generation, or analysis. Any such use is expressly prohibited.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package requestregistry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
)

// ErrNotFound is the answer for an id this session may not see.
//
// It is the same answer for "there is no such request" and "that request belongs
// to somebody else", because the two must be indistinguishable: an answer that
// told a caller which of the two it was would let it map other sessions' ids.
var ErrNotFound = errors.New("the request was not found for this session")

// defaultPoll is how often a wait re-reads the record when no event arrives.
//
// A wait is woken by notifications when they come, but a notification is an
// accelerator rather than the source of truth: it may be missed, the writer may
// be another replica, or the process may have just been restarted. The poll is
// what makes the wait correct without them.
const defaultPoll = time.Second

// Registry waits on the requests one session left behind.
//
// It holds the two facts a wait needs: where the records are read from and who
// is asking: so that a wait is one call. It holds no state between waits: a
// wait is woken by the bus when this process noticed something, and otherwise by
// reading the object again, and the object is what the answer is built from.
type Registry struct {
	// Store reads the requests.
	Store Store

	// Scope is the session whose requests may be seen.
	Scope Scope

	// Bus is where wakeups arrive. A nil one uses the process-wide bus, which is
	// what a handler and the API that wrote the status share.
	Bus *Bus

	// Poll is how often a wait re-reads the record when no notification arrives.
	// A zero value uses the package default.
	Poll time.Duration
}

// Lookup answers the receipt one id currently names.
func (r *Registry) Lookup(ctx context.Context, id string) (agentapi.Receipt, error) {
	return r.read(ctx, id)
}

// Await waits until the request changes, or the timeout comes.
//
// "Changes" is read from the same source as any answer: the wait re-reads the
// record and compares its phase. A wakeup event is only a reason to look again,
// which is what keeps the answer correct when events are missed and what keeps a
// restart from changing it: the state is in the object either way.
//
// A timeout is not an error. It answers with the receipt as it last stood, which
// is a request that is still pending; a caller is expected to ask again, and the
// receipt says how long to wait. A cancelled context is an error: nobody is left
// to read the answer.
func (r *Registry) Await(ctx context.Context, id string, timeout time.Duration) (agentapi.Receipt, error) {
	current, err := r.read(ctx, id)
	if err != nil {
		return agentapi.Receipt{}, err
	}
	if current.NextAction == agentapi.ActionDone || timeout <= 0 {
		return current, nil
	}

	wake, stop := r.bus().Subscribe(id)
	defer stop()

	poll := r.Poll
	if poll <= 0 {
		poll = defaultPoll
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		select {
		case <-ctx.Done():
			return current, ctx.Err()
		case <-deadline.C:
			return current, nil
		case <-ticker.C:
		case <-wake:
		}

		refreshed, err := r.read(ctx, id)
		if err != nil {
			return agentapi.Receipt{}, err
		}
		if refreshed.Phase != current.Phase || refreshed.NextAction != current.NextAction {
			return refreshed, nil
		}
		current = refreshed
		if current.NextAction == agentapi.ActionDone {
			return current, nil
		}
	}
}

// read answers one receipt, mapping "not here" to ErrNotFound.
func (r *Registry) read(ctx context.Context, id string) (agentapi.Receipt, error) {
	if r.Store == nil {
		return agentapi.Receipt{}, fmt.Errorf("the request registry has no store to read from")
	}
	receipt, found, err := r.Store.Lookup(ctx, r.Scope, id)
	if err != nil {
		return agentapi.Receipt{}, err
	}
	if !found {
		return agentapi.Receipt{}, ErrNotFound
	}
	return receipt, nil
}

func (r *Registry) bus() *Bus {
	if r.Bus != nil {
		return r.Bus
	}
	return DefaultBus()
}

// Notify tells the process-wide bus that one record may have changed.
//
// It is what a writer calls after it has written a status, and what a cache event
// handler calls when it sees one change. It accelerates the waiters of this
// process and is never the authority: a wait still reads the record, so a missed
// notification costs latency rather than correctness.
func Notify(id string) {
	DefaultBus().Notify(id)
}

// Bus is the process-local wakeup channel between whoever writes a record and
// whoever is waiting on it.
//
// It carries ids rather than states, and it is not a message queue: an
// undelivered notification costs one poll interval, not an answer. That is what
// lets the platform run several replicas without pretending the bus spans them: the wait is correct on its own, and the bus only makes it prompt.
type Bus struct {
	mu        sync.Mutex
	next      int
	waiters   map[string]map[int]chan struct{}
	observers map[int]func(id string)
}

// NewBus returns an empty bus.
func NewBus() *Bus {
	return &Bus{
		waiters:   make(map[string]map[int]chan struct{}),
		observers: make(map[int]func(id string)),
	}
}

var defaultBus = NewBus()

// DefaultBus is the bus the platform's handlers and controllers share.
func DefaultBus() *Bus { return defaultBus }

// Notify says one record may have changed.
//
// It wakes every waiter of that id and calls every registered observer. Neither
// is guaranteed to run before Notify returns in another goroutine: a waiter is
// woken, not answered: and a notification for an id nobody waits on is dropped
// on the floor, which is why it cannot be the record of anything.
func (b *Bus) Notify(id string) {
	if b == nil || id == "" {
		return
	}

	b.mu.Lock()
	waiters := make([]chan struct{}, 0, len(b.waiters[id]))
	for _, waiter := range b.waiters[id] {
		waiters = append(waiters, waiter)
	}
	observers := make([]func(string), 0, len(b.observers))
	for _, observer := range b.observers {
		observers = append(observers, observer)
	}
	b.mu.Unlock()

	for _, waiter := range waiters {
		select {
		case waiter <- struct{}{}:
		default:
			// A waiter that has not consumed its last wakeup is already going to
			// look again, and a second buffered event would not tell it more.
		}
	}
	for _, observer := range observers {
		observer(id)
	}
}

// Register calls notify for every record this bus is told about, until ctx ends.
//
// It is the callback form of a wait, for a caller that would rather be told than
// block: a cache event handler feeds the bus with Notify, and a caller that wants
// to react to several ids at once subscribes once rather than waiting on each. A
// registered observer must not block: it runs on the writer's goroutine, and a
// slow one slows the notification of everybody else.
func (b *Bus) Register(ctx context.Context, notify func(id string)) {
	if b == nil || notify == nil {
		return
	}

	b.mu.Lock()
	id := b.next
	b.next++
	b.observers[id] = notify
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		b.mu.Lock()
		delete(b.observers, id)
		b.mu.Unlock()
	}()
}

// Subscribe wakes on every notification for one id. The returned function
// removes the subscription; a caller defers it.
func (b *Bus) Subscribe(id string) (<-chan struct{}, func()) {
	wake := make(chan struct{}, 1)
	if b == nil || id == "" {
		return wake, func() {}
	}

	b.mu.Lock()
	subscription := b.next
	b.next++
	if b.waiters[id] == nil {
		b.waiters[id] = make(map[int]chan struct{})
	}
	b.waiters[id][subscription] = wake
	b.mu.Unlock()

	return wake, func() {
		b.mu.Lock()
		delete(b.waiters[id], subscription)
		if len(b.waiters[id]) == 0 {
			delete(b.waiters, id)
		}
		b.mu.Unlock()
	}
}
