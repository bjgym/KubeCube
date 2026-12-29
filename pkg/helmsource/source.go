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

// Package helmsource reads administrator-configured chart repositories.
// Callers check project grants before passing a repository and its scoped credentials.
package helmsource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

type Repository struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	URL        string   `json:"url"`
	Credential string   `json:"credential,omitempty"`
	Enabled    bool     `json:"enabled"`
	Projects   []string `json:"projects"`
	Data       []byte   `json:"-"`
}

type Auth struct {
	Username string `json:"-"`
	Password string `json:"-"`
}

type Selection struct {
	Repo       string `json:"repo"`
	RefType    string `json:"refType,omitempty"`
	Ref        string `json:"ref,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Path       string `json:"path,omitempty"`
	Chart      string `json:"chart,omitempty"`
	Version    string `json:"version,omitempty"`
	ValuesFile string `json:"valuesFile,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

type Catalog struct {
	Branches []string `json:"branches"`
	Tags     []string `json:"tags"`
	Ref      string   `json:"ref,omitempty"`
	Commit   string   `json:"commit,omitempty"`
	Charts   []Entry  `json:"charts"`
}

type Entry struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Description string   `json:"description"`
	Version     string   `json:"version"`
	AppVersion  string   `json:"appVersion"`
	ValuesFiles []string `json:"valuesFiles"`
}

// Chart and Values are server-side objects and must not be serialized in a response.
type Artifact struct {
	Selection Selection              `json:"selection"`
	Chart     *chart.Chart           `json:"-"`
	Values    map[string]interface{} `json:"-"`
}

const (
	maxPackage = 16 << 20
	maxContent = 48 << 20
	maxFiles   = 8192
	maxEntries = 10000
)

var (
	errURL        = errors.New("invalid Helm repository URL")
	errChart      = errors.New("invalid or unsupported Helm chart")
	errSelection  = errors.New("chart or values file not found")
	errChanged    = errors.New("chart digest or metadata changed")
	errLimit      = errors.New("Helm source exceeds size limit")
	ociName       = regexp.MustCompile(`^[a-z0-9]+(?:[._/-][a-z0-9]+)*$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func endpoint(r Repository) (*url.URL, error) {
	if r.Type == "offline" {
		if r.URL != "" || r.Credential != "" {
			return nil, errURL
		}
		return nil, nil
	}
	scheme := "https"
	switch r.Type {
	case "oci":
		scheme = "oci"
	case "git", "https":
	default:
		return nil, errURL
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != scheme || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(r.URL, "?#%\\ \t\r\n") || !strings.HasPrefix(r.URL, scheme+"://") || len(r.URL) > 2048 {
		return nil, errURL
	}
	if u.Path != "" && u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") {
		return nil, errURL
	}
	if r.Type == "oci" && !ociName.MatchString(strings.Trim(u.Path, "/")) {
		return nil, errURL
	}
	u.Scheme = "https"
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

// Validate checks the locator without contacting a remote system.
func Validate(r Repository) error {
	_, err := endpoint(r)
	return err
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func entry(m *chart.Metadata, dir string, files []string) Entry {
	return Entry{Name: m.Name, Version: m.Version, AppVersion: m.AppVersion, Description: m.Description, Path: dir, ValuesFiles: files}
}

// Browse is read-only. An empty Git branch resolves the server's symbolic HEAD.
func Browse(ctx context.Context, r Repository, a Auth, q Selection) (Catalog, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	u, err := endpoint(r)
	if err != nil {
		return Catalog{}, err
	}
	if err = ctx.Err(); err != nil {
		return Catalog{}, err
	}
	if (q.Repo != "" && q.Repo != r.Name) || (r.Type != "git" && (q.RefType != "" || q.Ref != "" || q.Commit != "" || q.Path != "")) {
		return Catalog{}, errSelection
	}
	catalog := Catalog{Branches: []string{}, Tags: []string{}, Charts: []Entry{}}
	switch r.Type {
	case "git":
		catalog, _, err = gitSource(ctx, u.String(), a, q, false)
	case "https":
		var entries []indexed
		entries, err = index(ctx, u, a)
		for _, v := range entries {
			catalog.Charts = append(catalog.Charts, v.Entry)
		}
	case "oci":
		catalog.Charts, err = registryTags(ctx, u, a)
	case "offline":
		var c *chart.Chart
		c, err = loadPackage(r.Data)
		if err == nil {
			names := []string{}
			for _, f := range c.Raw {
				if valuesName(f.Name) {
					names = append(names, f.Name)
				}
			}
			sort.Strings(names)
			catalog.Charts = append(catalog.Charts, entry(c.Metadata, "", names))
		}
	}
	if err != nil {
		return Catalog{}, err
	}
	if r.Type != "git" {
		sort.SliceStable(catalog.Charts, func(i, j int) bool {
			x, y := catalog.Charts[i], catalog.Charts[j]
			if x.Name != y.Name {
				return x.Name < y.Name
			}
			a, _ := semver.NewVersion(x.Version)
			b, _ := semver.NewVersion(y.Version)
			return a.GreaterThan(b)
		})
	}
	return catalog, nil
}

// Resolve returns a reproducible selection, including the concrete Git commit and
// artifact digest. Re-resolving an approved selection cannot silently replace it.
func Resolve(ctx context.Context, r Repository, a Auth, q Selection) (Artifact, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	u, err := endpoint(r)
	if err != nil {
		return Artifact{}, err
	}
	if err = ctx.Err(); err != nil {
		return Artifact{}, err
	}
	if q.Repo != "" && q.Repo != r.Name {
		return Artifact{}, errSelection
	}
	if q.Digest != "" && !digestPattern.MatchString(q.Digest) {
		return Artifact{}, errChanged
	}
	q.Repo = r.Name
	if r.Type == "git" {
		_, artifact, err := gitSource(ctx, u.String(), a, q, true)
		return artifact, err
	}
	if q.RefType != "" || q.Ref != "" || q.Commit != "" || q.Path != "" {
		return Artifact{}, errSelection
	}
	var data []byte
	switch r.Type {
	case "https":
		data, err = download(ctx, u, a, q)
	case "oci":
		data, err = registryChart(ctx, u, a, q)
	case "offline":
		data = r.Data
	}
	if err != nil {
		return Artifact{}, err
	}
	if len(data) > maxPackage {
		return Artifact{}, errLimit
	}
	sum := digest(data)
	if q.Digest != "" && q.Digest != sum {
		return Artifact{}, errChanged
	}
	c, err := loadPackage(data)
	if err != nil {
		return Artifact{}, err
	}
	return selectedChart(c, q, sum)
}

func valuesName(name string) bool {
	if strings.ContainsAny(name, "/\\:") {
		return false
	}
	ext := path.Ext(name)
	if ext != ".yaml" && ext != ".yml" {
		return false
	}
	return name == "values.yaml" || name == "values.yml" || strings.HasPrefix(name, "values-") || strings.HasPrefix(name, "values.") || strings.HasPrefix(name, "values_")
}

func selectedChart(c *chart.Chart, q Selection, sum string) (Artifact, error) {
	if (q.Chart != "" && q.Chart != c.Name()) || (q.Version != "" && q.Version != c.Metadata.Version) || (q.Digest != "" && q.Digest != sum) {
		return Artifact{}, errChanged
	}
	if c.Metadata.Type == "library" {
		return Artifact{}, errChart
	}
	var overrides map[string]interface{}
	if q.ValuesFile != "" && q.ValuesFile != "values.yaml" {
		if !valuesName(q.ValuesFile) {
			return Artifact{}, errSelection
		}
		for _, f := range c.Raw {
			if f.Name == q.ValuesFile {
				values, err := chartutil.ReadValues(f.Data)
				if err != nil {
					return Artifact{}, fmt.Errorf("%w: invalid values file", errChart)
				}
				overrides = values
				break
			}
		}
		if overrides == nil {
			return Artifact{}, errSelection
		}
	}
	values, err := chartutil.CoalesceValues(c, overrides)
	if err != nil {
		return Artifact{}, errChart
	}
	q.Chart, q.Version, q.Digest = c.Name(), c.Metadata.Version, sum
	return Artifact{Selection: q, Chart: c, Values: values}, nil
}
