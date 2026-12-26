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

package apiserver

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountRoutesWithoutRedirects(t *testing.T) {
	router := gin.New()
	router.RedirectTrailingSlash = false
	router.Use(func(c *gin.Context) {
		if c.FullPath() == "" {
			return
		}
		c.AbortWithStatus(http.StatusNoContent)
	})
	registerAccountRoutes(router)
	for _, route := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/user", 204}, {"POST", "/user/", 204}, {"GET", "/user/", 404}, {"POST", "/user", 404},
		{"POST", "/user/users", 204}, {"POST", "/key/create", 204}, {"GET", "/key", 204}, {"DELETE", "/key", 204},
	} {
		result := httptest.NewRecorder()
		router.ServeHTTP(result, httptest.NewRequest(route.method, "/api/v1/cube"+route.path, nil))
		if result.Code != route.status {
			t.Errorf("%s %s returned %d", route.method, route.path, result.Code)
		}
	}
	invalid := gin.New()
	invalid.RedirectTrailingSlash = false
	registerAccountRoutes(invalid)
	for _, body := range []string{"{", "{}"} {
		result := httptest.NewRecorder()
		invalid.ServeHTTP(result, httptest.NewRequest("POST", "/api/v1/cube/user/", strings.NewReader(body)))
		if result.Code != 400 {
			t.Errorf("invalid user body returned %d", result.Code)
		}
	}
}
