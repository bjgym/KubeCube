/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
