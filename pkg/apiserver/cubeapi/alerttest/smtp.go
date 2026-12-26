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
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

func (t transport) mail(ctx context.Context, p approval, s channelData, phase string) error {
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return errUnsupported
	}
	recipients, err := mail.ParseAddressList(s.To)
	if err != nil {
		return errUnsupported
	}
	conn, err := t.connect(ctx, p)
	if err != nil {
		return errUnavailable
	}
	defer conn.Close()
	if p.Port == 465 {
		conn = tls.Client(conn, t.tlsConfig(p))
	}
	client, err := smtp.NewClient(conn, p.Host)
	if err != nil {
		return errUnavailable
	}
	defer client.Close()
	if p.Port != 465 {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errRejected
		}
		if err = client.StartTLS(t.tlsConfig(p)); err != nil {
			return errRejected
		}
	}
	if s.AuthUsername != "" {
		ok, methods := client.Extension("AUTH")
		if !ok {
			return errRejected
		}
		var auth smtp.Auth
		for _, method := range strings.Fields(strings.ToUpper(methods)) {
			switch method {
			case "PLAIN":
				if s.password != "" {
					auth = smtp.PlainAuth(s.AuthIdentity, s.AuthUsername, s.password, p.Host)
				}
			case "CRAM-MD5":
				if s.cramSecret != "" && s.AuthIdentity == "" {
					auth = smtp.CRAMMD5Auth(s.AuthUsername, s.cramSecret)
				}
			}
			if auth != nil {
				break
			}
		}
		if auth == nil {
			return errRejected
		}
		if err = client.Auth(auth); err != nil {
			return errRejected
		}
	}
	if err = client.Mail(from.Address); err != nil {
		return errRejected
	}
	for _, to := range recipients {
		if err = client.Rcpt(to.Address); err != nil {
			return errRejected
		}
	}
	body, err := client.Data()
	if err != nil {
		return errRejected
	}
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: [KubeCube] Channel test (%s)\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n", s.From, s.To, time.Now().UTC().Format(time.RFC1123Z), phase, base64.StdEncoding.EncodeToString([]byte(testMessage(phase))))
	if err != nil || body.Close() != nil {
		return errUnavailable
	}
	// The final DATA response is the server's acceptance. QUIT is best effort.
	_ = client.Quit()
	return nil
}
