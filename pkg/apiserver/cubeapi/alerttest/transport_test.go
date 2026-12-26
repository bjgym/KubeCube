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
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func loopback(t *testing.T, server *httptest.Server, address string, p approval) transport {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return transport{roots: roots, dial: func(ctx context.Context, pinned string) (net.Conn, error) {
		if pinned != net.JoinHostPort(p.IP, strconv.Itoa(p.Port)) {
			t.Error("wrong pinned address")
			return nil, errUnavailable
		}
		d := net.Dialer{}
		return d.DialContext(ctx, "tcp", address)
	}}
}

func TestPinnedHTTPSWebhookAndWechat(t *testing.T) {
	p := policy()
	paths := make(chan string, 10)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Error("missing expected TLS name")
		}
		var body map[string]any
		if r.Method == "POST" && json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid payload")
		}
		switch r.URL.Path {
		case "/hook":
			if body["status"] != "resolved" || body["receiver"] != "support" || !strings.Contains(jsonText(body), "KubeCubeChannelTest") {
				t.Error("wrong notification")
			}
			w.WriteHeader(204)
		case "/redirect":
			http.Redirect(w, r, "https://example.com/other", 307)
		case "/cgi-bin/gettoken":
			if r.Method != "GET" || r.URL.Query().Get("corpsecret") != "fake&key" {
				t.Error("incorrect token exchange")
			}
			fmt.Fprint(w, `{"errcode":0,"access_token":"mock-token"}`)
		case "/cgi-bin/message/send":
			if r.URL.Query().Get("access_token") != "mock-token" || body["agentid"] != float64(321) || !strings.Contains(jsonText(body), "告警通知试发") {
				t.Error("incorrect wechat request")
			}
			if body["touser"] == "missing" {
				fmt.Fprint(w, `{"errcode":0,"invaliduser":"missing"}`)
			} else {
				fmt.Fprint(w, `{"errcode":0}`)
			}
		default:
			t.Error("unexpected call")
			w.WriteHeader(403)
		}
	}))
	defer server.Close()
	tr := loopback(t, server, server.Listener.Addr().String(), p)
	ctx := context.Background()
	for _, raw := range []string{"http://example.com", "https://example.com:444", "https://example.com.other", "https://user@example.com", "https://127.0.0.1", "https://example.com#invalid"} {
		if tr.send(ctx, p, channelData{URL: raw}, "firing") != errUnsupported {
			t.Error("unapproved endpoint")
		}
	}
	if err := tr.send(ctx, p, channelData{URL: "https://example.com/hook", SendResolved: true}, "resolved"); err != nil {
		t.Error(err)
	}
	if err := tr.send(ctx, p, channelData{URL: "https://example.com/redirect"}, "firing"); err != errRejected {
		t.Error("redirect must be refused")
	}
	p.Target.Channel = "wechat"
	s := channelData{CorpID: "dummy", AgentID: "321", apiKey: "fake&key", ToUser: "test", APIURL: "https://example.com/cgi-bin/"}
	if err := tr.send(ctx, p, s, "firing"); err != nil {
		t.Error(err)
	}
	s.ToUser = "missing"
	if err := tr.send(ctx, p, s, "firing"); err != errRejected {
		t.Error("partial failure should be reported")
	}
	close(paths)
	var got []string
	for path := range paths {
		got = append(got, path)
	}
	if strings.Join(got, ",") != "/hook,/redirect,/cgi-bin/gettoken,/cgi-bin/message/send,/cgi-bin/gettoken,/cgi-bin/message/send" {
		t.Fatal("unexpected request count or sequence")
	}
}

func TestSMTPRequiresTLSAndUsesSavedAddresses(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	for _, port := range []int{465, 587, 25} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			p := policy()
			p.Target.Channel = "email"
			p.Port = port
			s := channelData{From: "sender@example.invalid", To: "oncall@example.invalid", Smarthost: "example.com:" + strconv.Itoa(port), SendResolved: true, AuthUsername: "user", password: "mock"}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			tr := loopback(t, cert, listener.Addr().String(), p)
			done := make(chan string, 1)
			go func() {
				var commands []string
				defer func() { done <- strings.Join(commands, "\n") }()
				conn, e := listener.Accept()
				if e != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if port == 465 {
					conn = tls.Server(conn, cert.TLS)
				}
				reader := bufio.NewReader(conn)
				fmt.Fprint(conn, "220 example.com\r\n")
				data := false
				secure := port == 465
				for {
					line, e := reader.ReadString('\n')
					if e != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					commands = append(commands, line)
					if data && line != "." {
						continue
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						if secure {
							fmt.Fprint(conn, "250-example.com\r\n250 AUTH PLAIN\r\n")
						} else if port == 587 {
							fmt.Fprint(conn, "250-example.com\r\n250 STARTTLS\r\n")
						} else {
							fmt.Fprint(conn, "250 example.com\r\n")
						}
					case line == "STARTTLS":
						fmt.Fprint(conn, "220 begin\r\n")
						conn = tls.Server(conn, cert.TLS)
						reader = bufio.NewReader(conn)
						secure = true
					case strings.HasPrefix(line, "AUTH "):
						fmt.Fprint(conn, "235 accepted\r\n")
					case line == "DATA":
						data = true
						fmt.Fprint(conn, "354 ready\r\n")
					case line == "QUIT":
						fmt.Fprint(conn, "221 bye\r\n")
						return
					default:
						data = false
						fmt.Fprint(conn, "250 ok\r\n")
					}
				}
			}()
			ctx := context.Background()
			bad := s
			bad.To += "\r\nCc: other@example.invalid"
			if tr.send(ctx, p, bad, "resolved") != errUnsupported {
				t.Error("invalid recipient accepted")
			}
			err = tr.send(ctx, p, s, "resolved")
			if port == 25 && err != errRejected || port != 25 && err != nil {
				t.Fatalf("SMTP result %v", err)
			}
			commands := <-done
			if port == 25 {
				if strings.Contains(commands, "AUTH") || strings.Contains(commands, "MAIL") {
					t.Fatal("plaintext SMTP")
				}
				return
			}
			for _, expected := range []string{"AUTH PLAIN", "MAIL FROM:<sender@example.invalid>", "RCPT TO:<oncall@example.invalid>", "Subject: [KubeCube] Channel test (resolved)"} {
				if !strings.Contains(commands, expected) {
					t.Error("missing expected SMTP command")
				}
			}
		})
	}
}
