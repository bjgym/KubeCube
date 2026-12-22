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

package response

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
)

const topKey = "message"

type SuccessInfo struct {
	Message string `json:"message"`
}

// SuccessJsonReturn given a key message for any value to return json
func SuccessJsonReturn(c *gin.Context, v string) {
	c.JSON(http.StatusOK, gin.H{topKey: v})
	c.Abort()
}

func SuccessFileReturn(c *gin.Context, contentLength int64, contentType string, reader io.Reader, extraHeaders map[string]string) {
	c.DataFromReader(http.StatusOK, contentLength, contentType, reader, extraHeaders)
	c.Abort()
}

func SuccessReturn(c *gin.Context, obj interface{}) {
	if obj == nil {
		obj = SuccessInfo{
			Message: "success",
		}
	}
	c.JSON(http.StatusOK, obj)
	c.Abort()
}

func FailReturn(c *gin.Context, errorInfo *errcode.ErrorInfo, params ...interface{}) {
	c.JSON(errorInfo.Code, errcode.New(errorInfo, params...))
	c.Abort()
}

// FailReturnData answers a refusal with the structured half a caller can act on.
//
// It exists beside FailReturn rather than replacing it: most refusals are one
// sentence, and a caller that has to check for a missing map would pay for the
// few that carry one.
func FailReturnData(c *gin.Context, errorInfo *errcode.ErrorInfo, data map[string]interface{}, params ...interface{}) {
	c.JSON(errorInfo.Code, errcode.ErrorInfoData{
		ErrorInfo: errcode.New(errorInfo, params...),
		Data:      data,
	})
	c.Abort()
}
