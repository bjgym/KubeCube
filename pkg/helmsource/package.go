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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
)

func cleanFile(name string) bool {
	return fs.ValidPath(name) && name != "." && len(name) <= 1024 && strings.Count(name, "/") < 64 && !strings.ContainsAny(name, ":\\\r\n\t")
}

// The vendored Helm loader recursively opens bundled dependencies. Apply the
// same cumulative uncompressed budget to every archive before handing it off.
type archiveBudget struct {
	bytes int64
	files int
}

func (b *archiveBudget) check(data []byte, depth int) error {
	if depth > 8 || len(data) > maxPackage {
		return errLimit
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return errChart
	}
	defer gz.Close()
	in := io.LimitedReader{R: gz, N: maxContent + 1}
	tr := tar.NewReader(&in)
	seen := map[string]bool{}
	var root string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errChart
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || !cleanFile(h.Name) || seen[h.Name] {
			return errChart
		}
		dir, filename, ok := strings.Cut(h.Name, "/")
		if !ok || (root != "" && dir != root) {
			return errChart
		}
		root = dir
		seen[h.Name] = true
		b.files++
		b.bytes += h.Size
		if b.files > maxFiles || b.bytes > maxContent {
			return errLimit
		}
		if isDependency(filename) {
			nested, err := io.ReadAll(tr)
			if err != nil {
				return errChart
			}
			if err = b.check(nested, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err = io.Copy(io.Discard, &in); err != nil || in.N == 0 {
		return errLimit
	}
	return nil
}

func isDependency(filename string) bool {
	return path.Ext(filename) == ".tgz" && strings.Contains("/"+filename, "/charts/")
}

func loadPackage(data []byte) (*chart.Chart, error) {
	if err := new(archiveBudget).check(data, 0); err != nil {
		return nil, err
	}
	c, err := loader.LoadArchive(bytes.NewReader(data))
	if err != nil || !cleanFile(c.Name()) || strings.Contains(c.Name(), "/") {
		return nil, errChart
	}
	return c, nil
}
