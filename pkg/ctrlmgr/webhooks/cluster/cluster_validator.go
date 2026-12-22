/*
Copyright 2022 KubeCube Authors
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

package cluster

import (
	"fmt"
	"regexp"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/domain"
)

var (
	clusterLog clog.CubeLogger
	//clusterClient client.Client
)

type ClusterValidator struct {
	clusterv1.Cluster
}

func NewClusterValidator(mgrClient client.Client) *ClusterValidator {
	clusterLog = clog.WithName("Webhook").WithName("ClusterValidator")
	//clusterClient = mgrClient
	return &ClusterValidator{}
}

func (c *ClusterValidator) GetObjectKind() schema.ObjectKind {

	return c
}

func (c *ClusterValidator) DeepCopyObject() runtime.Object {
	return &ClusterValidator{}
}

func (c *ClusterValidator) ValidateCreate() (warnings admission.Warnings, err error) {
	log := clusterLog.WithValues("ValidateCreate", c.Name)
	log.Debug("Create validate start")
	err = generateValidate(c.Cluster)
	if err != nil {
		return nil, err
	}

	if err = domain.ValidatorDomainSuffix([]string{c.Spec.IngressDomainSuffix}); err != nil {
		return nil, err
	}
	log.Debug("Create validate success")
	return nil, nil
}

func (c *ClusterValidator) ValidateUpdate(old runtime.Object) (warnings admission.Warnings, err error) {
	log := clusterLog.WithValues("ValidateUpdate", c.Name)
	log.Debug("Update validate start")
	err = generateValidate(c.Cluster)
	if err != nil {
		return nil, err
	}

	if err = domain.ValidatorDomainSuffix([]string{c.Spec.IngressDomainSuffix}); err != nil {
		return nil, err
	}
	log.Debug("Update validate success")
	return nil, nil
}

func (c *ClusterValidator) ValidateDelete() (warnings admission.Warnings, err error) {

	return nil, nil
}

const qnameCharFmt string = "[A-Za-z0-9\u4e00-\u9fa5]"
const qnameExtCharFmt string = "[-A-Za-z0-9_\u4e00-\u9fa5]"
const qualifiedNameFmt string = "(" + qnameCharFmt + qnameExtCharFmt + "*)?" + qnameCharFmt
const annotationCnValueErrMsg string = "must consist of alphanumeric or chinese characters, '-', '_' or '.', and must start and end with an alphanumeric or chinese character"
const annotationCnValueLength int = 100
const annotationCnValueFmt string = "(" + qualifiedNameFmt + ")?"

var annotationCnValueRegexp = regexp.MustCompile("^" + annotationCnValueFmt + "$")

// generateValidate validate properties of cluster
func generateValidate(cluster clusterv1.Cluster) error {
	cnName, ok := cluster.GetAnnotations()[constants.CubeCnAnnotation]
	if ok {
		if err := isValidCnName(cnName); err != nil {
			return err
		}
	}

	return nil
}

func isValidCnName(value string) error {
	// can not use len to count cause chinese
	if utf8.RuneCountInString(value) > annotationCnValueLength {
		return fmt.Errorf(validation.MaxLenError(annotationCnValueLength))
	}

	if !annotationCnValueRegexp.MatchString(value) {
		return fmt.Errorf(validation.RegexError(annotationCnValueErrMsg, annotationCnValueFmt, "计算集群1", "member_集群-1", "123"))
	}

	return nil
}
