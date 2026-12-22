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
	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/conversion"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// resourceCatalogHandler answers the resource catalogue: every logical
// resource the platform proxies, with the versions the binding table
// records and the spans of minors each covers.
//
// It is the end of the front end's version knowledge. A console that reads
// this catalogue no longer hardcodes a group or a version: when Kubernetes
// moves a resource from beta to stable, the table gets a new row and every
// console answers the new fact on its next load — no rebuild, no literal
// to chase. The per-cluster answer (which spelling ONE cluster serves) is
// a different question and lives in the cluster's CapabilityProfile; this
// endpoint is the platform-wide statement.
type resourceCatalogHandler struct {
	enableConvert bool
}

func newResourceCatalogHandler(enableConvert bool) *resourceCatalogHandler {
	return &resourceCatalogHandler{enableConvert: enableConvert}
}

// catalogResource is one row of the catalogue as the console reads it.
type catalogResource struct {
	Group      string               `json:"group"`
	Kind       string               `json:"kind"`
	Plural     string               `json:"plural"`
	Namespaced bool                 `json:"namespaced"`
	Versions   []catalogVersionSpan `json:"versions"`
}

// catalogVersionSpan is one served version and the minor range covering it.
// A zero MinServer reads "since the beginning of the range this platform
// meets" and a zero MaxServer reads "still served"; the JSON carries them
// as omitted so the console sees only the facts there are.
type catalogVersionSpan struct {
	Version   string `json:"version"`
	MinServer int    `json:"minServer,omitempty"`
	MaxServer int    `json:"maxServer,omitempty"`
}

// GetResourceCatalog answers the whole table.
//
// @Summary Show the resource catalogue
// @Description list the logical resources the platform proxies, with each served version and the kubernetes minor range that covers it
// @Tags resources
// @Success 200 {object} map[string]interface{} "{\"total\":16,\"items\":[{\"group\":\"batch\",\"kind\":\"CronJob\",\"plural\":\"cronjobs\",\"namespaced\":true,\"versions\":[{\"version\":\"v1\",\"minServer\":21},{\"version\":\"v1beta1\",\"minServer\":8,\"maxServer\":20}]}]}"
// @Router /api/v1/cube/resources/catalog [get]
func (h *resourceCatalogHandler) GetResourceCatalog(c *gin.Context) {
	items := make([]catalogResource, 0, len(conversion.Bindings))
	for _, rb := range conversion.Bindings {
		spans := make([]catalogVersionSpan, 0, len(rb.Bindings))
		for _, b := range rb.Bindings {
			spans = append(spans, catalogVersionSpan{
				Version:   b.Version,
				MinServer: b.MinServer,
				MaxServer: b.MaxServer,
			})
		}
		items = append(items, catalogResource{
			Group:      rb.Group,
			Kind:       rb.Kind,
			Plural:     rb.Plural,
			Namespaced: rb.Namespaced,
			Versions:   spans,
		})
	}

	response.SuccessReturn(c, map[string]interface{}{
		"total": len(items),
		"items": items,
	})
}

// AddCatalogApisTo registers the catalogue under the console's path root.
func AddCatalogApisTo(root *gin.Engine, enableConvert bool) {
	h := newResourceCatalogHandler(enableConvert)
	root.GET(constants.ApiPathRoot+"/resources/catalog", h.GetResourceCatalog)
}
