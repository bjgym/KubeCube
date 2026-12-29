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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	dockerauth "github.com/containerd/containerd/remotes/docker/auth"
	"helm.sh/helm/v3/pkg/registry"
	"sigs.k8s.io/yaml"
)

var errFetch = errors.New("unable to read Helm repository, check address and credentials")

// Remote indexes, blob redirects and registry authentication challenges cannot
// delegate access to private networks or forward repository credentials.
func publicDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, errURL
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, errFetch
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	for _, addr := range addrs {
		if !addr.IP.IsGlobalUnicast() || addr.IP.IsPrivate() || addr.Zone != "" {
			continue
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(addr.IP.String(), port))
	}
	return nil, errURL
}

func get(ctx context.Context, origin, target *url.URL, a Auth, bearer string, limit int64) ([]byte, http.Header, error) {
	// Each hop builds a new request so even a subdomain never inherits credentials.
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	transport := &http.Transport{
		DialContext: publicDial, DisableKeepAlives: true,
		TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 1 << 20,
	}
	for hop := 0; hop < 5; hop++ {
		if target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" || !validPath(target.Path) {
			return nil, nil, errURL
		}
		req, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
		if err != nil {
			return nil, nil, errURL
		}
		req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json, */*")
		client.Transport = nil
		if !strings.EqualFold(origin.Host, target.Host) {
			client.Transport = transport
		} else if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		} else if a.Username != "" || a.Password != "" {
			req.SetBasicAuth(a.Username, a.Password)
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, nil, errFetch
		}
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			res.Body.Close()
			raw, parseErr := url.Parse(res.Header.Get("Location"))
			if parseErr != nil || !validPath(raw.Path) {
				return nil, nil, errURL
			}
			target, err = res.Location()
			if err != nil {
				return nil, nil, errFetch
			}
			continue
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			if hop == 0 && res.StatusCode == http.StatusUnauthorized {
				return nil, res.Header, errFetch
			}
			return nil, nil, errFetch
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		res.Body.Close()
		if err != nil {
			return nil, nil, errFetch
		}
		if int64(len(data)) > limit {
			return nil, nil, errLimit
		}
		return data, nil, nil
	}
	return nil, nil, errFetch
}

func validPath(p string) bool {
	for _, segment := range strings.Split(p, "/") {
		if segment == ".." || strings.ContainsAny(segment, "\\%\n\r") {
			return false
		}
	}
	return true
}

type indexed struct {
	Entry
	location *url.URL
	sum      string
}

func index(ctx context.Context, base *url.URL, a Auth) ([]indexed, error) {
	content, _, err := get(ctx, base, base.JoinPath("index.yaml"), a, "", 32<<20)
	if err != nil {
		return nil, err
	}
	var idx struct {
		APIVersion string `json:"apiVersion"`
		Entries    map[string][]struct {
			Name, Version, Description, AppVersion, Digest, Type string
			URLs                                                 []string `json:"urls"`
		} `json:"entries"`
	}
	if yaml.Unmarshal(content, &idx) != nil || idx.APIVersion != "v1" || idx.Entries == nil {
		return nil, errChart
	}
	var items []indexed
	for key, versions := range idx.Entries {
		for _, v := range versions {
			if key == "" || key != v.Name || v.Type == "library" || len(v.URLs) == 0 {
				continue
			}
			if _, err = semver.NewVersion(v.Version); err != nil {
				continue
			}
			location, e := url.Parse(v.URLs[0])
			if e != nil || !validPath(location.Path) || location.User != nil || location.Fragment != "" {
				continue
			}
			location = base.JoinPath("index.yaml").ResolveReference(location)
			if location.Scheme != "https" || location.Hostname() == "" {
				continue
			}
			sum := ""
			if v.Digest != "" {
				sum = "sha256:" + strings.TrimPrefix(strings.ToLower(v.Digest), "sha256:")
			}
			items = append(items, indexed{Entry: Entry{Name: key, Version: v.Version, Description: v.Description, AppVersion: v.AppVersion, ValuesFiles: []string{"values.yaml"}}, location: location, sum: sum})
			if len(items) > maxEntries {
				return nil, errLimit
			}
		}
	}
	return items, nil
}

func download(ctx context.Context, base *url.URL, a Auth, q Selection) ([]byte, error) {
	items, err := index(ctx, base, a)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Name != q.Chart || item.Version != q.Version {
			continue
		}
		data, _, err := get(ctx, base, item.location, a, "", maxPackage)
		if err != nil {
			return nil, err
		}
		if item.sum != "" && item.sum != digest(data) {
			return nil, errChanged
		}
		return data, nil
	}
	return nil, errSelection
}

// The SDK's Pull method uses a background context and an unbounded in-memory
// blob store. Use the distribution API with the same limits as HTTPS packages.
func registryGet(ctx context.Context, u *url.URL, a Auth, what string, limit int64) ([]byte, error) {
	repo := strings.TrimPrefix(u.Path, "/")
	target := &url.URL{Scheme: "https", Host: u.Host, Path: "/v2/" + repo + "/" + what}
	data, header, err := get(ctx, u, target, a, "", limit)
	if err == nil || header == nil {
		return data, err
	}
	for _, challenge := range dockerauth.ParseAuthHeader(header) {
		if challenge.Scheme != dockerauth.BearerAuth {
			continue
		}
		realm, parseErr := url.Parse(challenge.Parameters["realm"])
		if parseErr != nil {
			return nil, errFetch
		}
		params := realm.Query()
		params.Set("scope", "repository:"+repo+":pull")
		params.Set("service", challenge.Parameters["service"])
		realm.RawQuery = params.Encode()
		body, _, e := get(ctx, u, realm, a, "", 1<<20)
		if e != nil {
			return nil, e
		}
		var response struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		if json.Unmarshal(body, &response) != nil {
			return nil, errFetch
		}
		if response.Token == "" {
			response.Token = response.AccessToken
		}
		if response.Token == "" {
			return nil, errFetch
		}
		content, _, e := get(ctx, u, target, a, response.Token, limit)
		return content, e
	}
	return nil, errFetch
}

func registryTags(ctx context.Context, u *url.URL, a Auth) ([]Entry, error) {
	content, err := registryGet(ctx, u, a, "tags/list", 2<<20)
	if err != nil {
		return nil, err
	}
	var tags struct {
		Tags []string `json:"tags"`
	}
	if json.Unmarshal(content, &tags) != nil {
		return nil, errFetch
	}
	entries := []Entry{}
	for _, tag := range tags.Tags {
		version := strings.ReplaceAll(tag, "_", "+")
		if _, err = semver.StrictNewVersion(version); err != nil {
			continue
		}
		entries = append(entries, Entry{Name: path.Base(u.Path), Version: version, ValuesFiles: []string{"values.yaml"}})
		if len(entries) > maxEntries {
			return nil, errLimit
		}
	}
	return entries, nil
}

func registryChart(ctx context.Context, u *url.URL, a Auth, q Selection) ([]byte, error) {
	if _, err := semver.StrictNewVersion(q.Version); err != nil || q.Chart != path.Base(u.Path) {
		return nil, errSelection
	}
	content, err := registryGet(ctx, u, a, "manifests/"+strings.ReplaceAll(q.Version, "+", "_"), 1<<20)
	if err != nil {
		return nil, err
	}
	type descriptor struct {
		MediaType, Digest string
		Size              int64
	}
	var manifest struct {
		SchemaVersion int
		Config        descriptor
		Layers        []descriptor
	}
	if json.Unmarshal(content, &manifest) != nil || manifest.SchemaVersion != 2 || manifest.Config.MediaType != registry.ConfigMediaType {
		return nil, errChart
	}
	for _, layer := range manifest.Layers {
		if layer.MediaType != registry.ChartLayerMediaType && layer.MediaType != registry.LegacyChartLayerMediaType {
			continue
		}
		if !digestPattern.MatchString(layer.Digest) || layer.Size < 1 || layer.Size > maxPackage {
			return nil, errChart
		}
		blob, e := registryGet(ctx, u, a, "blobs/"+layer.Digest, layer.Size)
		if e != nil {
			return nil, e
		}
		if int64(len(blob)) != layer.Size || digest(blob) != layer.Digest {
			return nil, errChanged
		}
		return blob, nil
	}
	return nil, errChart
}
