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

package resourcemanage

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func newCatalogRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	AddCatalogApisTo(r, true)
	return r
}

func TestCatalogAnswersEveryTableRow(t *testing.T) {
	r := newCatalogRouter()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, constants.ApiPathRoot+"/resources/catalog", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("catalog must answer 200, got %d: %s", w.Code, w.Body.String())
	}

	body := w.Body.String()
	for _, kind := range []string{"CronJob", "Ingress", "PodDisruptionBudget", "Deployment", "Pod"} {
		if !strings.Contains(body, kind) {
			t.Fatalf("catalog must carry %s", kind)
		}
	}
}

func TestCatalogCronJobCarriesBothSpans(t *testing.T) {
	r := newCatalogRouter()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, constants.ApiPathRoot+"/resources/catalog", nil)
	r.ServeHTTP(w, req)

	envelope := struct {
		Total int `json:"total"`
		Items []struct {
			Kind       string `json:"kind"`
			Group      string `json:"group"`
			Plural     string `json:"plural"`
			Namespaced bool   `json:"namespaced"`
			Versions   []struct {
				Version   string `json:"version"`
				MinServer int    `json:"minServer"`
				MaxServer int    `json:"maxServer"`
			} `json:"versions"`
		} `json:"items"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("body must carry items: %v", err)
	}
	if envelope.Total == 0 {
		t.Fatalf("catalog reports a zero total")
	}

	for _, item := range envelope.Items {
		if item.Kind != "CronJob" {
			continue
		}
		if item.Group != "batch" || item.Plural != "cronjobs" || !item.Namespaced {
			t.Fatalf("cronjob row shape wrong: %+v", item)
		}
		if len(item.Versions) != 2 {
			t.Fatalf("cronjob must carry both spellings; got %d", len(item.Versions))
		}
		sawV1, sawBeta := false, false
		for _, v := range item.Versions {
			switch v.Version {
			case "v1":
				sawV1 = true
				if v.MinServer != 21 {
					t.Fatalf("cronjob v1 must start at 21; got %d", v.MinServer)
				}
			case "v1beta1":
				sawBeta = true
				if v.MinServer != 8 || v.MaxServer != 20 {
					t.Fatalf("cronjob beta must span 8..20; got %d..%d", v.MinServer, v.MaxServer)
				}
			}
		}
		if !sawV1 || !sawBeta {
			t.Fatalf("cronjob spans incomplete: v1=%v v1beta1=%v", sawV1, sawBeta)
		}
		return
	}
	t.Fatalf("cronjob row missing from catalog")
}
