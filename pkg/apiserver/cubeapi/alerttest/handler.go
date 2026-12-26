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

package alerttest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// The request names exactly one saved channel. There is no client-provided
// transport address, credential, template, destination list or message.
type target struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Config    string `json:"config"`
	UID       string `json:"uid"`
	Version   string `json:"resourceVersion"`
	Receiver  string `json:"receiver"`
	Channel   string `json:"channel"`
	Number    int    `json:"number"` // one-based within that receiver's channel type
}

type testRequest struct {
	Target      target    `json:"target"`
	Phase       string    `json:"phase"`
	Confirm     string    `json:"confirm"`
	RequestID   string    `json:"requestId"`
	RequestedAt time.Time `json:"requestedAt"`
}

type secretPin struct {
	Name    string `json:"name"`
	UID     string `json:"uid"`
	Version string `json:"resourceVersion"`
}

type approval struct {
	Target        target      `json:"target"`
	AllowRecovery bool        `json:"allowRecovery"`
	Users         []string    `json:"users"`
	Secrets       []secretPin `json:"secrets"`
	Host          string      `json:"host"`
	IP            string      `json:"ip"`
	Port          int         `json:"port"`
}

var channels = map[string]string{"wechat": "wechatConfigs", "webhook": "webhookConfigs", "email": "emailConfigs"}
var requestID = regexp.MustCompile("^[a-f0-9]{32}$")

func (t target) valid() bool {
	return len(validation.IsDNS1123Subdomain(t.Cluster)) == 0 && len(validation.IsDNS1123Label(t.Namespace)) == 0 && len(validation.IsDNS1123Subdomain(t.Config)) == 0 &&
		t.UID != "" && t.Version != "" && strings.TrimSpace(t.Receiver) != "" && t.Number > 0 && channels[t.Channel] != ""
}

// Exclude non-public translation, benchmark, carrier and reserved ranges
// which netip still classifies as global unicast.
var restricted = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"),
}

func (a approval) valid() bool {
	ip, err := netip.ParseAddr(a.IP)
	// Connect only to an operator-pinned, public address. No proxy, lookup,
	// wildcard rule, redirect or hostname supplied by the HTTP caller.
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range restricted {
		if prefix.Contains(ip) {
			return false
		}
	}
	for _, user := range a.Users {
		if strings.TrimSpace(user) == "" || user == "*" {
			return false
		}
	}
	if !a.Target.valid() || len(a.Users) == 0 || a.Port < 1 || a.Port > 65535 || len(validation.IsDNS1123Subdomain(a.Host)) > 0 || !strings.Contains(a.Host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(a.Host); err == nil {
		return false
	}
	names := map[string]bool{}
	for _, pin := range a.Secrets {
		if len(validation.IsDNS1123Subdomain(pin.Name)) != 0 || names[pin.Name] || pin.UID == "" || pin.Version == "" {
			return false
		}
		names[pin.Name] = true
	}
	return true
}

func strictJSON(r io.Reader, v any) bool {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func loadApprovals(raw string) []approval {
	var policies []approval
	if !strictJSON(strings.NewReader(raw), &policies) {
		return nil
	}
	seen := map[target]bool{}
	for _, entry := range policies {
		if !entry.valid() || seen[entry.Target] {
			return nil
		}
		seen[entry.Target] = true
	}
	return policies
}

type handler struct {
	policies []approval
	saved    func(context.Context, string, approval, string) (channelData, error)
	claim    func(context.Context, testRequest, time.Time) error
	send     func(context.Context, approval, channelData, string) error
	now      func() time.Time
}

func Register(r *gin.Engine) {
	h := handler{
		policies: loadApprovals(os.Getenv("KUBECUBE_ALERT_TEST_APPROVALS")),
		saved:    readSaved, claim: claimAttempt, send: transport{}.send, now: time.Now,
	}
	r.POST(constants.ApiPathRoot+"/alerts/test", h.handle)
}

var (
	errForbidden   = errors.New("forbidden")
	errStale       = errors.New("stale")
	errDisabled    = errors.New("recovery disabled")
	errUnsupported = errors.New("unsupported")
	errDuplicate   = errors.New("duplicate")
	errRejected    = errors.New("rejected")
	errUnavailable = errors.New("unavailable")
)

func (h handler) handle(c *gin.Context) {
	user := c.GetString(constants.UserName)
	var req testRequest
	c.Header("Cache-Control", "no-store")
	if user == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"message": "请先登录"})
		return
	}
	if c.ContentType() != "application/json" || c.Request.URL.RawQuery != "" || c.GetHeader("X-KubeCube-Alert-Test") != "confirm" ||
		!strictJSON(http.MaxBytesReader(c.Writer, c.Request.Body, 4096), &req) || !req.Target.valid() || req.Confirm != req.Target.Config ||
		(req.Phase != "firing" && req.Phase != "resolved") || !requestID.MatchString(req.RequestID) {
		c.JSON(http.StatusBadRequest, gin.H{"message": "需明确确认单条已保存的渠道。请重新选择并核对名称。"})
		return
	}
	reply := func(code int, status, msg string) {
		// A closed response vocabulary keeps connector errors, URLs, recipients
		// and token exchange responses out of both the UI and audit events.
		c.JSON(code, gin.H{"requestId": req.RequestID, "channel": req.Target.Channel, "number": req.Target.Number, "phase": req.Phase, "status": status, "time": h.now().UTC(), "message": msg})
	}
	now := h.now()
	if now.Sub(req.RequestedAt) > 45*time.Second || req.RequestedAt.Sub(now) > 10*time.Second {
		reply(409, "expired", "试发确认已过期，请校准时间并重新确认。")
		return
	}
	var selected *approval
	for i, p := range h.policies {
		if p.Target != req.Target {
			continue
		}
		for _, operator := range p.Users {
			if operator == user {
				selected = &h.policies[i]
				break
			}
		}
	}
	if selected == nil {
		reply(403, "unapproved", "当前用户、配置版本或渠道未获试发批准，请联系平台管理员。")
		return
	}
	if req.Phase == "resolved" && !selected.AllowRecovery {
		reply(403, "recovery-disabled", "未批准此渠道的恢复通知试发。")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	saved, err := h.saved(ctx, user, *selected, req.Phase)
	if err == nil {
		err = h.claim(ctx, req, h.now())
	}
	if err != nil {
		switch err {
		case errForbidden:
			reply(403, "forbidden", "请检查当前用户对该配置的读取、修改权限及必要的 Secret 读取权限。")
		case errStale:
			reply(409, "changed", "配置或凭据已经变更，请刷新并重新核准。")
		case errDisabled:
			reply(409, "recovery-disabled", "已保存的渠道未开启恢复通知。")
		case errUnsupported:
			reply(422, "unsupported", "已保存的渠道配置不完整、依赖未提供的全局配置或不符合出口策略。")
		case errDuplicate:
			reply(409, "duplicate", "此渠道已受理同类试发。请等待一分钟，避免重复投递。")
		default:
			reply(503, "unavailable", "无法核对配置或登记试发，未发送。")
		}
		return
	}
	if err = h.send(ctx, *selected, saved, req.Phase); err != nil {
		if err == errRejected {
			reply(502, "rejected", "通知服务未完全接受试发，请核对渠道配置及接收情况。")
		} else {
			reply(502, "unknown", "未收到明确回执，投递结果未知。请先核实接收情况，勿重复试发。")
		}
		return
	}
	reply(200, "accepted", "通知服务已接受本次试发，请向目标接收人核实。")
}
