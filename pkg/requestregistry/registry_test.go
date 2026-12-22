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
	"sync"
	"testing"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
)

// fakeStore is an informer-shaped stand-in for the platform's objects: it holds
// one receipt per id and a test changes it the way a controller would, so a wait
// can be tested against a phase moving without a cluster.
type fakeStore struct {
	mu       sync.Mutex
	receipts map[string]agentapi.Receipt
	err      error
}

func newFakeStore(receipts ...agentapi.Receipt) *fakeStore {
	store := &fakeStore{receipts: make(map[string]agentapi.Receipt, len(receipts))}
	for _, receipt := range receipts {
		store.receipts[receipt.RequestID] = receipt
	}
	return store
}

func (s *fakeStore) Lookup(_ context.Context, _ Scope, id string) (agentapi.Receipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return agentapi.Receipt{}, false, s.err
	}
	receipt, ok := s.receipts[id]
	return receipt, ok, nil
}

func (s *fakeStore) set(phase string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt := s.receipts["pr-0001"]
	receipt.Phase = phase
	receipt.NextAction = agentapi.NextActionFor(agentapi.RequestKindPermission, phase)
	receipt.WaitingOn = agentapi.WaitingOnFor(agentapi.RequestKindPermission, phase)
	s.receipts["pr-0001"] = receipt
}

func pendingPermission() agentapi.Receipt {
	return agentapi.Receipt{
		RequestID:  "pr-0001",
		Kind:       agentapi.RequestKindPermission,
		Phase:      PendingPhase,
		NextAction: agentapi.ActionAwait,
	}
}

func newTestRegistry(store Store, bus *Bus) *Registry {
	return &Registry{
		Store: store,
		Scope: Scope{Namespace: "demo-space1", SessionUID: "uid-1", SessionName: "sess-1"},
		Bus:   bus,
		Poll:  5 * time.Millisecond,
	}
}

// A wait that nobody wakes ends when its timeout comes, and it is not an error:
// the request is still pending and the caller is told so.
func TestAwaitTimesOutWithThePendingReceipt(t *testing.T) {
	store := newFakeStore(pendingPermission())
	registry := newTestRegistry(store, NewBus())

	started := time.Now()
	receipt, err := registry.Await(context.Background(), "pr-0001", 40*time.Millisecond)
	elapsed := time.Since(started)

	if err != nil {
		t.Fatalf("Await: %v, want the pending receipt", err)
	}
	if receipt.Phase != PendingPhase {
		t.Errorf("phase = %q, want %q", receipt.Phase, PendingPhase)
	}
	if elapsed < 30*time.Millisecond {
		t.Errorf("the wait returned after %v, before its timeout", elapsed)
	}
	if elapsed > time.Second {
		t.Errorf("the wait returned after %v, well past its timeout", elapsed)
	}
}

// A notification is a reason to look again: the wait returns the state the record
// moved to, not the state the notifier claimed.
func TestAwaitWakesOnNotify(t *testing.T) {
	store := newFakeStore(pendingPermission())
	bus := NewBus()
	registry := newTestRegistry(store, bus)

	went := make(chan struct{})
	go func() {
		defer close(went)
		time.Sleep(10 * time.Millisecond)
		store.set("Approved")
		bus.Notify("pr-0001")
	}()

	started := time.Now()
	receipt, err := registry.Await(context.Background(), "pr-0001", 2*time.Second)
	elapsed := time.Since(started)
	<-went

	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if receipt.Phase != "Approved" {
		t.Errorf("phase = %q, want the phase the record moved to", receipt.Phase)
	}
	if receipt.NextAction != agentapi.ActionDone {
		t.Errorf("next action = %q, want done", receipt.NextAction)
	}
	if elapsed > time.Second {
		t.Errorf("the wait took %v although it was notified", elapsed)
	}
}

// The notification is an accelerator, not the truth: a change nobody notified is
// still seen, because the wait re-reads the record.
func TestAwaitSeesAChangeWithoutANotification(t *testing.T) {
	store := newFakeStore(pendingPermission())
	registry := newTestRegistry(store, NewBus())

	go func() {
		time.Sleep(15 * time.Millisecond)
		store.set("Rejected")
	}()

	receipt, err := registry.Await(context.Background(), "pr-0001", 2*time.Second)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if receipt.Phase != "Rejected" {
		t.Errorf("phase = %q, want the change the poll saw", receipt.Phase)
	}
}

// A record that has already finished is answered without holding the call: there
// is nothing to wait for.
func TestAwaitReturnsATerminalReceiptImmediately(t *testing.T) {
	done := pendingPermission()
	done.Phase = "Approved"
	done.NextAction = agentapi.ActionDone
	registry := newTestRegistry(newFakeStore(done), NewBus())

	started := time.Now()
	receipt, err := registry.Await(context.Background(), "pr-0001", 5*time.Second)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if receipt.Phase != "Approved" {
		t.Errorf("phase = %q, want the recorded phase", receipt.Phase)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("a finished record was waited on for %v", elapsed)
	}
}

// An id this session may not see is not found, and there is nothing to wait for.
func TestAwaitUnknownRequestIsNotFound(t *testing.T) {
	registry := newTestRegistry(newFakeStore(), NewBus())

	if _, err := registry.Await(context.Background(), "pr-0001", time.Second); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Await = %v, want ErrNotFound", err)
	}
}

// A read failure is reported rather than turned into "pending": an outage that
// looked like a pending request would keep a caller waiting on nothing.
func TestAwaitReportsAReadFailure(t *testing.T) {
	store := newFakeStore(pendingPermission())
	store.err = errors.New("the cache is not synced")
	registry := newTestRegistry(store, NewBus())

	if _, err := registry.Await(context.Background(), "pr-0001", time.Second); err == nil {
		t.Fatal("Await = nil, want the read failure")
	}
}

// A cancelled wait belongs to nobody: the caller left, so the wait says so rather
// than answering into a closed connection.
func TestAwaitReportsACancelledContext(t *testing.T) {
	registry := newTestRegistry(newFakeStore(pendingPermission()), NewBus())

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	if _, err := registry.Await(ctx, "pr-0001", 5*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("Await = %v, want the cancellation", err)
	}
}

// A registered observer is called for every id the bus is told about, which is
// how a caller that would rather be told than block subscribes.
func TestBusRegisterReceivesNotifications(t *testing.T) {
	bus := NewBus()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seen := make(chan string, 2)
	bus.Register(ctx, func(id string) { seen <- id })

	bus.Notify("pr-0001")
	bus.Notify("cr-0002")

	for _, want := range []string{"pr-0001", "cr-0002"} {
		select {
		case got := <-seen:
			if got != want {
				t.Errorf("observer saw %q, want %q", got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("the observer was not called for %q", want)
		}
	}

	// A notification for an id nobody watches is dropped rather than blocking the
	// writer.
	bus.Notify("")
}

// An already-woken waiter is not made to queue events: the buffered wakeup is
// enough, and a second one would only tell it to look again at the same state.
func TestBusNotifyNeverBlocks(t *testing.T) {
	bus := NewBus()
	wake, stop := bus.Subscribe("pr-0001")
	defer stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			bus.Notify("pr-0001")
		}
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Notify blocked on a waiter that had not consumed its wakeup")
	}

	select {
	case <-wake:
	case <-time.After(time.Second):
		t.Fatal("the subscriber was never woken")
	}
}
