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

package scout

import (
	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

const subPath = "/scout"

func AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot + subPath)
	r.POST("/heartbeat", Scout)
}

// Scout collects information from wardens
// todo(weilaaa): to optimize it for reduce goroutine use
func Scout(c *gin.Context) {
	w := &scout.WardenInfo{}
	err := c.BindJSON(w)
	if err != nil {
		clog.Info("parse request body failed: %v", err)
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	internalCluster, err := multicluster.Interface().Get(w.Cluster)
	if err != nil && internalCluster == nil {
		clog.Debug("wait for cluster %v sync", w.Cluster)
		response.FailReturn(c, errcode.GetResourceError("cluster"))
		return
	}

	if internalCluster != nil && internalCluster.Scout != nil {
		// An L1 namespace-grain member is registered without a scout; a stray
		// heartbeat must not dereference a nil scout and take cube down.
		// use goroutine to fast return
		go func() {
			// send warden info to scout receiver
			internalCluster.Scout.Receiver <- *w
		}()
	}

	response.SuccessReturn(c, nil)
}
