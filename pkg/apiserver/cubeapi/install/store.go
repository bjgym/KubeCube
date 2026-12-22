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

package install

import (
	"time"
)

// TokenStore keeps the record one minted token left behind, keyed by the cluster
// name it may onboard.
//
// It is an interface because the answer has to survive a restart and be the same
// on every replica: a token held in one process's memory works exactly once, on
// whichever replica happens to serve it, which on an HA pivot is a coin flip
// that shows up as "the command worked for a colleague and not for me". The
// implementation the platform uses writes the record onto the Cluster object
// the token is for; tests use the in-memory one below.
//
// The interface is deliberately this small. Minting writes one record, redeeming
// reads it and marks it used, and issuing again replaces it — anything more
// invites the store to become a place where onboarding state lives, and the
// Cluster object is that place.
type TokenStore interface {
	// Save writes the record for the cluster it names, replacing whatever was
	// there. A second command for the same cluster invalidates the first, which
	// is what an operator asking for a new command expects.
	Save(clusterName string, record Record) error

	// Load answers the record for this cluster. It reports no error for "there
	// is none": a cluster nobody has minted a command for is the ordinary state,
	// not a failure.
	Load(clusterName string) (Record, bool, error)

	// MarkUsed writes the moment the token was spent. A caller that has already
	// decided the token is good calls this before serving anything, so a token
	// cannot be redeemed twice by two requests racing.
	MarkUsed(clusterName string, at time.Time) error

	// Clear removes the record, so a spent or expired command leaves nothing
	// behind for the next reader of the cluster to puzzle over.
	Clear(clusterName string) error
}

// MemoryStore is the in-memory TokenStore. It is exported because the handler
// tests and a single-replica local run both use it.
//
// It is not the store a deployment gets: see TokenStore for why.
type MemoryStore struct {
	records map[string]Record
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{records: make(map[string]Record)}
}

func (m *MemoryStore) Save(clusterName string, record Record) error {
	if m.records == nil {
		m.records = make(map[string]Record)
	}
	m.records[clusterName] = record
	return nil
}

func (m *MemoryStore) Load(clusterName string) (Record, bool, error) {
	record, ok := m.records[clusterName]
	return record, ok, nil
}

func (m *MemoryStore) MarkUsed(clusterName string, at time.Time) error {
	record, ok := m.records[clusterName]
	if !ok {
		return nil
	}
	used := at
	record.UsedAt = &used
	m.records[clusterName] = record
	return nil
}

func (m *MemoryStore) Clear(clusterName string) error {
	delete(m.records, clusterName)
	return nil
}
