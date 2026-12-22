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

package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

const githubUserUrl = "https://api.github.com/user"

type githubProvider struct {
	ClientID       string `json:"clientID" yaml:"clientID"`
	ClientSecret   string `json:"clientSecret" yaml:"clientSecret"`
	GitHubIsEnable bool   `json:"gitHubIsEnable" yaml:"gitHubIsEnable"`
}

type tokenInfo struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
}

type githubIdentity struct {
	Login             string    `json:"login"`
	ID                int       `json:"id"`
	NodeID            string    `json:"node_id"`
	AvatarURL         string    `json:"avatar_url"`
	GravatarID        string    `json:"gravatar_id"`
	URL               string    `json:"url"`
	HTMLURL           string    `json:"html_url"`
	FollowersURL      string    `json:"followers_url"`
	FollowingURL      string    `json:"following_url"`
	GistsURL          string    `json:"gists_url"`
	StarredURL        string    `json:"starred_url"`
	SubscriptionsURL  string    `json:"subscriptions_url"`
	OrganizationsURL  string    `json:"organizations_url"`
	ReposURL          string    `json:"repos_url"`
	EventsURL         string    `json:"events_url"`
	ReceivedEventsURL string    `json:"received_events_url"`
	Type              string    `json:"type"`
	SiteAdmin         bool      `json:"site_admin"`
	Name              string    `json:"name"`
	Company           string    `json:"company"`
	Blog              string    `json:"blog"`
	Location          string    `json:"location"`
	Email             string    `json:"email"`
	Hireable          bool      `json:"hireable"`
	Bio               string    `json:"bio"`
	PublicRepos       int       `json:"public_repos"`
	PublicGists       int       `json:"public_gists"`
	Followers         int       `json:"followers"`
	Following         int       `json:"following"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	TwitterUsername   string    `json:"twitter_username"`
}

func (g githubIdentity) GetRespHeader() http.Header {
	return nil
}

func (g githubIdentity) GetUserName() string {
	return g.Login
}

func (g githubIdentity) GetGroup() string {
	return ""
}

func (g githubIdentity) GetUserEmail() string {
	return g.Email
}

func (g githubIdentity) GetAccountId() string {
	return ""
}

func GetProvider() githubProvider {
	config := getConfig()
	return githubProvider{
		ClientID:       config.ClientID,
		ClientSecret:   config.ClientSecret,
		GitHubIsEnable: config.GitHubIsEnable,
	}
}

func (g *githubProvider) IdentityExchange(code string) (identityprovider.Identity, error) {
	if g.ClientID == "" || g.ClientSecret == "" {
		clog.Error("clientId or clientSecret is null")
		return nil, errors.New("clientId or clientSecret is null")
	}

	// get token
	url := fmt.Sprintf("https://github.com/login/oauth/access_token?client_id=%s&client_secret=%s&code=%s", g.ClientID, g.ClientSecret, code)
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		clog.Error("new http post request err: %v", err)
		return nil, err
	}
	req.Header.Set("accept", "application/json")
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		clog.Error("request to github for token error: %v", err)
		return nil, err
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		clog.Error("read response error: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	if strings.Contains(string(respBody), "bad_verification_code") {
		clog.Error("%v", string(respBody))
		return nil, errors.New("bad verification code")
	}

	var t tokenInfo
	err = json.Unmarshal(respBody, &t)
	if err != nil {
		return nil, err
	}

	// get user info by token
	req, err = http.NewRequest(http.MethodGet, githubUserUrl, nil)
	if err != nil {
		clog.Error("new http get request err: %v", err)
		return nil, err
	}
	req.Header.Set("accept", "application/json")
	req.Header.Set("Authorization", "token "+t.AccessToken)
	resp, err = client.Do(req)
	if err != nil {
		clog.Error("request to github for user info error: %v", err)
		return nil, err
	}

	respBody, err = io.ReadAll(resp.Body)
	if err != nil {
		clog.Error("read response error: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		clog.Error("response code is not 200")
		return nil, errors.New("response code is not 200")
	}

	var identity githubIdentity
	err = json.Unmarshal(respBody, &identity)
	if err != nil {
		return nil, err
	}

	return identity, nil
}
