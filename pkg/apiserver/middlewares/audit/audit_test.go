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

package audit

import (
	"bytes"
	"context"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gogf/gf/v2/i18n/gi18n"
	"github.com/google/uuid"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type header struct {
	Key   string
	Value string
}

func performRequest(r http.Handler, method, path string, body []byte, headers ...header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if body != nil {
		req.Body = ioutil.NopCloser(bytes.NewBuffer(body))
	}
	for _, h := range headers {
		req.Header.Add(h.Key, h.Value)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestSendEvent(t *testing.T) {
	e := &Event{
		EventTime:       time.Now().Unix(),
		EventVersion:    "V1",
		SourceIpAddress: "127.0.0.1",
		RequestMethod:   http.MethodPost,
		ResponseStatus:  http.StatusOK,
		Url:             "/api/v1/cube/login",
		UserIdentity:    &UserIdentity{"admin"},
		UserAgent:       "HTTP",
		EventType:       constants.EventTypeUserWrite,
		RequestId:       uuid.New().String(),
	}

	sendEvent(e)
}

func TestGetEventName(t *testing.T) {
	file, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	// The fixture lives at KubeCube/test/i18n, four levels up from this package. The old
	// TrimSuffix only worked on a forward-slash path, so on Windows it cut nothing and the
	// path came out as .../audittest/i18n, which does not exist.
	file = filepath.Join(file, "..", "..", "..", "..", "test", "i18n")

	e := &Event{}
	ctx := context.Background()
	enInstance := gi18n.Instance()
	if err := enInstance.SetPath(file); err != nil {
		t.Fatalf("i18n path %q: %v", file, err)
	}
	enInstance.SetLanguage("en")
	h := Handler{
		enInstance,
		enInstance,
	}

	// check post method
	router1 := gin.New()
	router1.POST("/api/v1/cube/proxy/clusters/:cluster/api/v1/namespaces/:namespace/services", func(c *gin.Context) {
		e = h.handleProxyApi(ctx, c, *e)
		return
	})
	_ = performRequest(router1, http.MethodPost, "/api/v1/cube/proxy/clusters/pivot-cluster/api/v1/namespaces/dev/services", []byte(""))
	if e.EventName != "createService" {
		t.Errorf("POST on services: event name is %q, want %q", e.EventName, "createService")
	}

	// check put method
	router2 := gin.New()
	router2.PUT("/api/v1/cube/proxy/clusters/:cluster/api/v1/namespaces/:namespace/secrets/:name", func(c *gin.Context) {
		e = h.handleProxyApi(ctx, c, *e)
		return
	})
	_ = performRequest(router2, http.MethodPut, "/api/v1/cube/proxy/clusters/pivot-cluster/api/v1/namespaces/dev/secrets/secretA", []byte(""))
	if e.EventName != "updateSecret" {
		t.Errorf("PUT on secrets: event name is %q, want %q", e.EventName, "updateSecret")
	}
}
