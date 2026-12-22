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

package ldap

import (
	"fmt"
	"net/http"

	"github.com/go-ldap/ldap"
	"k8s.io/apimachinery/pkg/api/errors"

	"github.com/kubecube-io/kubecube/pkg/authentication"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

const (
	ldapAttributeObjectClass    = "objectClass"
	ldapAttributeObjectCategory = "objectCategory"
)

var Config = authentication.LdapConfig{}

func IsLdapOpen() bool {
	return Config.LdapIsEnable
}

type ldapProvider struct {
	LdapObjectClass      string `json:"ldapObjectClass,omitempty"`
	LdapLoginNameConfig  string `json:"ldapLoginNameConfig,omitempty"`
	LdapObjectCategory   string `json:"ldapObjectCategory,omitempty"`
	LdapServer           string `json:"ldapServer,omitempty"`
	LdapPort             string `json:"ldapPort,omitempty"`
	LdapBaseDN           string `json:"ldapBaseDN,omitempty"`
	LdapAdminUserAccount string `json:"ldapAdminUserAccount,omitempty"`
	LdapAdminPassword    string `json:"ldapAdminPassword,omitempty"`
}

type ldapIdentity struct {
	Username string
}

func (l *ldapIdentity) GetRespHeader() http.Header {
	return nil
}

func (l *ldapIdentity) GetUserName() string {
	return l.Username
}

func (l *ldapIdentity) GetGroup() string {
	return ""
}

func (l *ldapIdentity) GetUserEmail() string {
	return ""
}

func (l *ldapIdentity) GetAccountId() string {
	return ""
}

func GetProvider() ldapProvider {
	return ldapProvider{
		LdapObjectClass:      Config.LdapObjectClass,
		LdapLoginNameConfig:  Config.LdapLoginNameConfig,
		LdapObjectCategory:   Config.LdapObjectCategory,
		LdapServer:           Config.LdapServer,
		LdapPort:             Config.LdapPort,
		LdapBaseDN:           Config.LdapBaseDN,
		LdapAdminUserAccount: Config.LdapAdminUserAccount,
		LdapAdminPassword:    Config.LdapAdminPassword}
}

func (l *ldapIdentity) GetUserID() string {
	return l.Username
}

func (l *ldapIdentity) GetUsername() string {
	return l.Username
}

func (l ldapProvider) Authenticate(username string, password string) (identityprovider.Identity, error) {

	// create connection by admin account and password
	conn, err := l.newConn()
	if err != nil {
		clog.Error("%v", err)
		return nil, err
	}

	// request to ldap server with user name
	filter := "("
	if l.LdapObjectCategory != "" || l.LdapObjectClass != "" {
		filter += "&"
	}
	if l.LdapObjectCategory != "" {
		filter = fmt.Sprintf("(%s=%s)", ldapAttributeObjectCategory, l.LdapObjectCategory)
	}
	if l.LdapObjectClass != "" {
		filter += fmt.Sprintf("(%s=%s)", ldapAttributeObjectClass, l.LdapObjectClass)
	}
	filter += fmt.Sprintf("(%s=%s))", l.LdapLoginNameConfig, username)
	result, err := conn.Search(&ldap.SearchRequest{
		BaseDN:       l.LdapBaseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    1,
		TimeLimit:    0,
		TypesOnly:    false,
		Filter:       filter,
	})
	if err != nil {
		clog.Error("search ldap err: %v", err)
		return nil, err
	}

	// if response result num != 1, password is wrong
	if result == nil || len(result.Entries) != 1 {
		clog.Debug("result is null or result is not only")
		return nil, errors.NewUnauthorized("incorrect password")
	}

	// request to ldap server with result username and user password input
	entry := result.Entries[0]
	if err = conn.Bind(entry.DN, password); err != nil {
		clog.Info("verify user password")
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			clog.Info("password wrong")
			return nil, errors.NewUnauthorized("incorrect password")
		}
		return nil, err
	}

	defer conn.Close()

	return &ldapIdentity{
		Username: username,
	}, nil
}

func (l *ldapProvider) newConn() (*ldap.Conn, error) {
	var host = l.LdapServer
	if l.LdapPort != "" {
		host += ":" + l.LdapPort
	}
	conn, err := ldap.Dial("tcp", host)
	if err != nil {
		clog.Error("connect to ldap server err: %s", err)
		return nil, err
	}

	err = conn.Bind(l.LdapAdminUserAccount, l.LdapAdminPassword)
	if err != nil {
		clog.Error("bind ldap server by admin password error: %v", err)
		return nil, err
	}
	return conn, nil
}
