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

package alertconfig

import (
	"reflect"
	"testing"
)

func TestSecretReferences(t *testing.T) {
	tests := []struct {
		name string
		spec interface{}
		want []string
	}{
		{
			name: "a wechat receiver names its credential secret",
			spec: map[string]interface{}{
				"receivers": []interface{}{
					map[string]interface{}{
						"name": "ops",
						"wechatConfigs": []interface{}{
							map[string]interface{}{
								"apiSecret": map[string]interface{}{"name": "wechat-token", "key": "token"},
							},
						},
					},
				},
			},
			want: []string{"wechat-token"},
		},
		{
			name: "an email receiver names its auth secret",
			spec: map[string]interface{}{
				"receivers": []interface{}{
					map[string]interface{}{
						"name": "mail",
						"emailConfigs": []interface{}{
							map[string]interface{}{
								"authSecret": map[string]interface{}{"name": "smtp-auth", "key": "password"},
							},
						},
					},
				},
			},
			want: []string{"smtp-auth"},
		},
		{
			name: "a webhook receiver can name several secrets, nested in its http config",
			spec: map[string]interface{}{
				"receivers": []interface{}{
					map[string]interface{}{
						"name": "hook",
						"webhookConfigs": []interface{}{
							map[string]interface{}{
								"httpConfig": map[string]interface{}{
									"basicAuth": map[string]interface{}{
										"password": map[string]interface{}{"name": "hook-password", "key": "password"},
									},
									"authorization": map[string]interface{}{
										"credentials": map[string]interface{}{"name": "hook-token", "key": "token"},
									},
								},
							},
						},
					},
				},
			},
			want: []string{"hook-password", "hook-token"},
		},
		{
			// a route matcher carries name with value; reading it as a secret
			// would copy an object that does not exist and never converge
			name: "a route matcher is not a secret reference",
			spec: map[string]interface{}{
				"route": map[string]interface{}{
					"receiver": "ops",
					"matchers": []interface{}{
						map[string]interface{}{"name": "kubecube_io_owner", "value": "t1-p1-ops"},
					},
				},
			},
			want: []string{},
		},
		{
			name: "a receiver name is not a secret reference",
			spec: map[string]interface{}{
				"receivers": []interface{}{
					map[string]interface{}{"name": "ops"},
				},
			},
			want: []string{},
		},
		{
			name: "the same secret named twice is reported once",
			spec: map[string]interface{}{
				"receivers": []interface{}{
					map[string]interface{}{
						"wechatConfigs": []interface{}{
							map[string]interface{}{"apiSecret": map[string]interface{}{"name": "shared", "key": "a"}},
						},
						"emailConfigs": []interface{}{
							map[string]interface{}{"authSecret": map[string]interface{}{"name": "shared", "key": "b"}},
						},
					},
				},
			},
			want: []string{"shared"},
		},
		{
			name: "an absent spec names nothing",
			spec: nil,
			want: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := secretReferences(tt.spec); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("secretReferences() = %v, want %v", got, tt.want)
			}
		})
	}
}
