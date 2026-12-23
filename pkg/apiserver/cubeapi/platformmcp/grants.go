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

package platformmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	grantSecretLabel = "kubecube.io/platform-mcp-grant"
	grantSecretData  = "grant.json"
)

// GrantStore persists external platform MCP authorizations. The secret is
// returned only by IssueGrant and is never read back from the store; a store
// holds the digest and the grant metadata enough to revoke it.
type GrantStore interface {
	Create(ctx context.Context, grant Grant) error
	GetByID(ctx context.Context, id string) (Grant, error)
	ListByOwner(ctx context.Context, owner string) ([]Grant, error)
	Update(ctx context.Context, grant Grant) error
}

// IssueGrant mints one grant id, token and metadata. It does not persist the
// grant; the caller writes the returned Grant through a GrantStore.
func IssueGrant(now time.Time, owner, clientName, description string, tools []string, ttl time.Duration) (Grant, string, error) {
	if owner == "" {
		return Grant{}, "", fmt.Errorf("a grant needs an owner")
	}
	if clientName == "" {
		return Grant{}, "", fmt.Errorf("a grant needs a client name")
	}
	if ttl <= 0 {
		ttl = DefaultGrantTTL
	}
	if ttl > MaxGrantTTL {
		ttl = MaxGrantTTL
	}

	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return Grant{}, "", fmt.Errorf("minting a grant id: %w", err)
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return Grant{}, "", fmt.Errorf("minting a grant token: %w", err)
	}

	id := "g" + hex.EncodeToString(idBytes)
	token := TokenPrefix + id + "." + base64.RawURLEncoding.EncodeToString(secretBytes)
	grant := Grant{
		ID:          id,
		Owner:       owner,
		Client:      clientName,
		Description: description,
		Tools:       append([]string(nil), tools...),
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
		TokenHash:   tokenDigest(token),
	}
	return grant, token, nil
}

// ParseGrantToken splits a bearer token into its grant id and secret. It
// verifies the token's own shape only; the stored digest is checked by the
// caller after reading the grant.
func ParseGrantToken(token string) (id, secret string, err error) {
	if len(token) < len(TokenPrefix)+1 || token[:len(TokenPrefix)] != TokenPrefix {
		return "", "", fmt.Errorf("the token is not a platform MCP grant")
	}
	rest := token[len(TokenPrefix):]
	dot := -1
	for i := len(rest) - 1; i >= 0; i-- {
		if rest[i] == '.' {
			dot = i
			break
		}
	}
	if dot <= 0 || dot == len(rest)-1 {
		return "", "", fmt.Errorf("the grant token is malformed")
	}
	id = rest[:dot]
	if !validGrantID(id) {
		return "", "", fmt.Errorf("the grant token names no valid grant")
	}
	return id, rest[dot+1:], nil
}

// validGrantID keeps a token-supplied id to the shape IssueGrant mints. The id
// becomes part of a Secret name, so a token must not be able to choose a path
// outside the grant namespace by presenting an arbitrary id.
func validGrantID(id string) bool {
	if len(id) < 2 || id[0] != 'g' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// verifyGrantToken compares a presented token's digest with the stored digest
// in constant time so a caller cannot learn a grant's secret byte by byte.
func verifyGrantToken(grant Grant, token string) error {
	if grant.TokenHash == "" {
		return fmt.Errorf("the grant holds no token digest")
	}
	if subtle.ConstantTimeCompare([]byte(grant.TokenHash), []byte(tokenDigest(token))) != 1 {
		return fmt.Errorf("the grant token does not match")
	}
	return nil
}

// MemoryGrantStore is the in-process grant store used by tests and by a
// deployment that has not wired Kubernetes.
type MemoryGrantStore struct {
	mu     sync.RWMutex
	grants map[string]Grant
}

// NewMemoryGrantStore returns an empty in-memory store.
func NewMemoryGrantStore() *MemoryGrantStore {
	return &MemoryGrantStore{grants: make(map[string]Grant)}
}

func (s *MemoryGrantStore) Create(_ context.Context, grant Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.grants[grant.ID]; exists {
		return fmt.Errorf("grant %s already exists", grant.ID)
	}
	s.grants[grant.ID] = grant
	return nil
}

func (s *MemoryGrantStore) GetByID(_ context.Context, id string) (Grant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grant, ok := s.grants[id]
	if !ok {
		return Grant{}, fmt.Errorf("grant %s does not exist", id)
	}
	return grant, nil
}

func (s *MemoryGrantStore) ListByOwner(_ context.Context, owner string) ([]Grant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Grant, 0)
	for _, grant := range s.grants {
		if grant.Owner == owner {
			out = append(out, grant)
		}
	}
	sortGrantsNewestFirst(out)
	return out, nil
}

func (s *MemoryGrantStore) Update(_ context.Context, grant Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.grants[grant.ID]; !exists {
		return fmt.Errorf("grant %s does not exist", grant.ID)
	}
	s.grants[grant.ID] = grant
	return nil
}

// SecretGrantStore stores each grant as a Secret in the cube namespace. The
// token is never written; only its digest is. Reading by id uses a direct
// client, so revoking a grant takes effect on the next call rather than after
// a cache resync.
type SecretGrantStore struct {
	Namespace string
}

// NewSecretGrantStore returns a store bound to the cube namespace.
func NewSecretGrantStore() *SecretGrantStore {
	return &SecretGrantStore{Namespace: env.CubeNamespace()}
}

func (s *SecretGrantStore) namespace() string {
	if s.Namespace != "" {
		return s.Namespace
	}
	return env.CubeNamespace()
}

func (s *SecretGrantStore) kube() (client.Client, error) {
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	if cli == nil || cli.Direct() == nil {
		return nil, fmt.Errorf("the platform's own cluster client is not available")
	}
	return cli.Direct(), nil
}

func grantSecretName(id string) string {
	return "platformmcp-grant-" + id
}

func (s *SecretGrantStore) Create(ctx context.Context, grant Grant) error {
	kube, err := s.kube()
	if err != nil {
		return err
	}
	data, err := json.Marshal(grant)
	if err != nil {
		return fmt.Errorf("encoding grant %s: %w", grant.ID, err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      grantSecretName(grant.ID),
			Namespace: s.namespace(),
			Labels:    map[string]string{grantSecretLabel: "true"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{grantSecretData: data},
	}
	if err := kube.Create(ctx, secret); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("grant %s already exists", grant.ID)
		}
		return fmt.Errorf("storing grant %s: %w", grant.ID, err)
	}
	return nil
}

func (s *SecretGrantStore) GetByID(ctx context.Context, id string) (Grant, error) {
	kube, err := s.kube()
	if err != nil {
		return Grant{}, err
	}
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: s.namespace(), Name: grantSecretName(id)}
	if err := kube.Get(ctx, key, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return Grant{}, fmt.Errorf("grant %s does not exist", id)
		}
		return Grant{}, fmt.Errorf("reading grant %s: %w", id, err)
	}
	var grant Grant
	if err := json.Unmarshal(secret.Data[grantSecretData], &grant); err != nil {
		return Grant{}, fmt.Errorf("decoding grant %s: %w", id, err)
	}
	return grant, nil
}

func (s *SecretGrantStore) ListByOwner(ctx context.Context, owner string) ([]Grant, error) {
	kube, err := s.kube()
	if err != nil {
		return nil, err
	}
	selector := labels.SelectorFromSet(labels.Set{grantSecretLabel: "true"})
	list := &corev1.SecretList{}
	if err := kube.List(ctx, list, &client.ListOptions{Namespace: s.namespace(), LabelSelector: selector}); err != nil {
		return nil, fmt.Errorf("listing platform MCP grants: %w", err)
	}
	out := make([]Grant, 0, len(list.Items))
	for i := range list.Items {
		var grant Grant
		if err := json.Unmarshal(list.Items[i].Data[grantSecretData], &grant); err != nil {
			continue
		}
		if grant.Owner == owner {
			out = append(out, grant)
		}
	}
	sortGrantsNewestFirst(out)
	return out, nil
}

func (s *SecretGrantStore) Update(ctx context.Context, grant Grant) error {
	kube, err := s.kube()
	if err != nil {
		return err
	}
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: s.namespace(), Name: grantSecretName(grant.ID)}
	if err := kube.Get(ctx, key, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("grant %s does not exist", grant.ID)
		}
		return fmt.Errorf("reading grant %s: %w", grant.ID, err)
	}
	data, err := json.Marshal(grant)
	if err != nil {
		return fmt.Errorf("encoding grant %s: %w", grant.ID, err)
	}
	secret.Data = map[string][]byte{grantSecretData: data}
	if err := kube.Update(ctx, secret); err != nil {
		return fmt.Errorf("updating grant %s: %w", grant.ID, err)
	}
	return nil
}

func sortGrantsNewestFirst(grants []Grant) {
	for i := 0; i < len(grants); i++ {
		for j := i + 1; j < len(grants); j++ {
			if grants[j].CreatedAt.After(grants[i].CreatedAt) {
				grants[i], grants[j] = grants[j], grants[i]
			}
		}
	}
}
