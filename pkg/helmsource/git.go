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

package helmsource

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"sigs.k8s.io/yaml"
)

var (
	shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	errGit     = errors.New("unable to read Git repository or pinned commit")
	errRef     = errors.New("invalid Git reference or commit")
)

type gitClient struct {
	dir  string
	auth Auth
}

type boundedOutput struct {
	bytes.Buffer
	max int
}

func (w *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > w.max-w.Len() {
		return 0, errLimit
	}
	return w.Buffer.Write(data)
}

// Use a fresh bare repository, never a checkout. The command line contains no
// credentials, and no user configuration, hooks or credential helpers are used.
func (g gitClient) run(ctx context.Context, input string, limit int, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = g.dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https", "GIT_LITERAL_PATHSPECS=1", "LC_ALL=C"}
	if g.auth.Username != "" || g.auth.Password != "" {
		header := base64.StdEncoding.EncodeToString([]byte(g.auth.Username + ":" + g.auth.Password))
		cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+header)
	}
	cmd.Stdin = strings.NewReader(input)
	out := &boundedOutput{max: limit}
	// Hide bytes.Buffer's ReaderFrom to enforce the cap for io.Copy as well.
	cmd.Stdout = struct{ io.Writer }{out}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errLimit) {
			return nil, errLimit
		}
		return nil, errGit
	}
	return out.Bytes(), nil
}

func refCatalog(raw []byte, q Selection) (Catalog, error) {
	refs := map[string]string{}
	var head string
	for _, line := range strings.Split(string(raw), "\n") {
		hash, name, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		if name == "HEAD" && strings.HasPrefix(hash, "ref: refs/heads/") {
			head = strings.TrimPrefix(hash, "ref: refs/heads/")
			continue
		}
		if shaPattern.MatchString(hash) {
			refs[name] = hash
		}
		if len(refs) > maxEntries {
			return Catalog{}, errLimit
		}
	}
	c := Catalog{Charts: []Entry{}, Tags: []string{}, Branches: []string{}, Ref: q.Ref}
	for name := range refs {
		if strings.HasPrefix(name, "refs/heads/") {
			c.Branches = append(c.Branches, strings.TrimPrefix(name, "refs/heads/"))
		}
		if strings.HasPrefix(name, "refs/tags/") && !strings.HasSuffix(name, "^{}") {
			c.Tags = append(c.Tags, strings.TrimPrefix(name, "refs/tags/"))
		}
	}
	sort.Strings(c.Branches)
	sort.Strings(c.Tags)
	switch q.RefType {
	case "", "branch":
		if c.Ref == "" {
			c.Ref = head
		}
		c.Commit = refs["refs/heads/"+c.Ref]
	case "tag":
		if strings.Contains(c.Ref, "^") {
			return Catalog{}, errRef
		}
		key := "refs/tags/" + c.Ref
		c.Commit = refs[key+"^{}"]
		if c.Commit == "" {
			c.Commit = refs[key]
		}
	case "commit":
		c.Commit = strings.ToLower(c.Ref)
		if c.Ref == "" {
			c.Commit = q.Commit
			c.Ref = q.Commit
		}
	default:
		return Catalog{}, errRef
	}
	if q.Commit != "" {
		if q.RefType == "commit" && c.Commit != q.Commit {
			return Catalog{}, errRef
		}
		if q.RefType != "commit" && (c.Commit == "" || (q.Digest == "" && c.Commit != q.Commit)) {
			return Catalog{}, errChanged
		}
		c.Commit = q.Commit
	}
	if !shaPattern.MatchString(c.Commit) {
		return Catalog{}, errRef
	}
	return c, nil
}

func gitSource(ctx context.Context, remote string, a Auth, q Selection, resolve bool) (Catalog, Artifact, error) {
	dir, err := os.MkdirTemp("", "kubecube-helm-git-")
	if err != nil {
		return Catalog{}, Artifact{}, errGit
	}
	defer os.RemoveAll(dir)
	g := gitClient{dir: dir, auth: a}
	if _, err = g.run(ctx, "", 1<<16, "init", "--bare", "--quiet", "--template="); err != nil {
		return Catalog{}, Artifact{}, err
	}
	catalog, err := g.fetch(ctx, remote, q)
	if err != nil {
		return Catalog{}, Artifact{}, err
	}
	return g.read(ctx, catalog, q, resolve)
}

func (g gitClient) fetch(ctx context.Context, remote string, q Selection) (Catalog, error) {
	raw, err := g.run(ctx, "", 4<<20, "-c", "http.followRedirects=false", "ls-remote", "--symref", "--", remote, "HEAD", "refs/heads/*", "refs/tags/*")
	if err != nil {
		return Catalog{}, err
	}
	catalog, err := refCatalog(raw, q)
	if err != nil {
		return Catalog{}, err
	}
	if err = g.fetchCommit(ctx, remote, catalog.Commit); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

// A shallow clone can still contain large unrelated blobs. Keep Git in pack
// mode and stop it if the temporary pack or its index grows beyond the budget.
func (g gitClient) fetchCommit(ctx context.Context, remote, commit string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := g.run(ctx, "", 1<<16, "-c", "http.followRedirects=false",
			"-c", "fetch.fsckObjects=true", "-c", "fetch.unpackLimit=1",
			"fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--", remote, commit)
		done <- err
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				return err
			}
			return g.packSize()
		case <-tick.C:
			if err := g.packSize(); err != nil {
				cancel()
				<-done
				return err
			}
		}
	}
}

func (g gitClient) packSize() error {
	files, err := os.ReadDir(filepath.Join(g.dir, "objects", "pack"))
	if err != nil {
		return errGit
	}
	var size int64
	for _, file := range files {
		info, err := file.Info()
		if os.IsNotExist(err) {
			continue // Git renamed a temporary pack while we listed it.
		}
		if err != nil {
			return errGit
		}
		size += info.Size()
		if size > 128<<20 {
			return errLimit
		}
	}
	return nil
}

type blob struct {
	hash, name string
	size       int
	regular    bool
}

func (g gitClient) tree(ctx context.Context, commit string) ([]blob, error) {
	// ls-tree also accepts bare trees and tags. A pinned revision identifies a commit only.
	if !shaPattern.MatchString(commit) {
		return nil, errRef
	}
	objectType, err := g.run(ctx, "", 64, "cat-file", "-t", commit)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(objectType)) != "commit" {
		return nil, errRef
	}
	raw, err := g.run(ctx, "", 8<<20, "ls-tree", "--full-tree", "-l", "-r", "-z", commit)
	if err != nil {
		return nil, err
	}
	var files []blob
	for _, row := range bytes.Split(raw, []byte{0}) {
		if len(row) == 0 {
			continue
		}
		meta, name, ok := strings.Cut(string(row), "\t")
		columns := strings.Fields(meta)
		if !ok || len(columns) != 4 || !shaPattern.MatchString(columns[2]) {
			return nil, errGit
		}
		size, err := strconv.Atoi(columns[3])
		regular := columns[0] == "100644" || columns[0] == "100755"
		if regular && (err != nil || size < 0) {
			return nil, errGit
		}
		files = append(files, blob{hash: columns[2], name: name, size: size, regular: regular})
		if len(files) > 50000 {
			return nil, errLimit
		}
	}
	return files, nil
}

func (g gitClient) readBlobs(ctx context.Context, list []blob) (map[string][]byte, error) {
	var query strings.Builder
	size := 0
	for _, file := range list {
		if !file.regular || !cleanFile(file.name) {
			return nil, errChart
		}
		if file.size > maxContent-size {
			return nil, errLimit
		}
		size += file.size
		query.WriteString(file.hash + "\n")
	}
	if len(list) > maxFiles {
		return nil, errLimit
	}
	data, err := g.run(ctx, query.String(), size+len(list)*100, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	reader := bufio.NewReader(bytes.NewReader(data))
	result := map[string][]byte{}
	for _, file := range list {
		header, err := reader.ReadString('\n')
		if err != nil || header != fmt.Sprintf("%s blob %d\n", file.hash, file.size) {
			return nil, errGit
		}
		payload := make([]byte, file.size)
		if _, err = io.ReadFull(reader, payload); err != nil {
			return nil, errGit
		}
		if next, e := reader.ReadByte(); e != nil || next != '\n' {
			return nil, errGit
		}
		result[file.name] = payload
	}
	return result, nil
}

func (g gitClient) read(ctx context.Context, catalog Catalog, q Selection, resolve bool) (Catalog, Artifact, error) {
	files, err := g.tree(ctx, catalog.Commit)
	if err != nil {
		return Catalog{}, Artifact{}, err
	}
	var metas []blob
	values := map[string][]string{}
	for _, file := range files {
		if !file.regular || !cleanFile(file.name) {
			continue
		}
		dir := path.Dir(file.name)
		if resolve && dir != q.Path {
			continue
		}
		if path.Base(file.name) == "Chart.yaml" && file.size <= 1<<20 {
			metas = append(metas, file)
		}
		if valuesName(path.Base(file.name)) {
			values[dir] = append(values[dir], path.Base(file.name))
		}
	}
	metadata, err := g.readBlobs(ctx, metas)
	if err != nil {
		return Catalog{}, Artifact{}, err
	}
	for _, file := range metas {
		var md chart.Metadata
		if yaml.Unmarshal(metadata[file.name], &md) != nil || md.Validate() != nil || md.Type == "library" || !cleanFile(md.Name) || strings.Contains(md.Name, "/") {
			continue
		}
		dir := path.Dir(file.name)
		names := values[dir]
		if names == nil {
			names = []string{}
		}
		catalog.Charts = append(catalog.Charts, entry(&md, dir, names))
	}
	if !resolve {
		return catalog, Artifact{}, nil
	}
	if len(catalog.Charts) != 1 {
		return Catalog{}, Artifact{}, errSelection
	}
	q.Commit, q.Ref = catalog.Commit, catalog.Ref
	if q.RefType == "" {
		q.RefType = "branch"
	}
	artifact, err := g.load(ctx, files, q)
	return catalog, artifact, err
}

func (g gitClient) load(ctx context.Context, files []blob, q Selection) (Artifact, error) {
	var selected []blob
	for _, file := range files {
		if q.Path != "." {
			if !strings.HasPrefix(file.name, q.Path+"/") {
				continue
			}
			file.name = strings.TrimPrefix(file.name, q.Path+"/")
		}
		selected = append(selected, file)
	}
	data, err := g.readBlobs(ctx, selected)
	if err != nil {
		return Artifact{}, err
	}
	// Let Helm evaluate .helmignore on regular files in an isolated tree.
	dir, err := os.MkdirTemp("", "kubecube-helm-chart-")
	if err != nil {
		return Artifact{}, errGit
	}
	defer os.RemoveAll(dir)
	h := sha256.New()
	budget := archiveBudget{}
	for _, file := range selected {
		if err = ctx.Err(); err != nil {
			return Artifact{}, err
		}
		content := data[file.name]
		if isDependency(file.name) {
			if err = budget.check(content, 1); err != nil {
				return Artifact{}, err
			}
		}
		filename := filepath.Join(dir, filepath.FromSlash(file.name))
		if err = os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			return Artifact{}, errChart
		}
		f, e := os.OpenFile(filename, os.O_WRONLY|os.O_EXCL|os.O_CREATE, 0600)
		if e != nil {
			return Artifact{}, errChart
		}
		_, e = f.Write(content)
		if closeErr := f.Close(); e != nil || closeErr != nil {
			return Artifact{}, errChart
		}
		fmt.Fprintf(h, "%s\x00%d\x00", file.name, file.size)
		h.Write(content)
	}
	c, err := loader.LoadDir(dir)
	if err != nil {
		return Artifact{}, errChart
	}
	return selectedChart(c, q, fmt.Sprintf("sha256:%x", h.Sum(nil)))
}
