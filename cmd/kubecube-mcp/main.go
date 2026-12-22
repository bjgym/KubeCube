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

// Command kubecube-mcp serves the Model Context Protocol surface an external
// agent reaches the platform through.
//
// It holds no cluster credential. The tools it advertises call the KubeCube API
// with the session's token, and the platform decides what may happen; the
// surface only narrows what a session may ask for.
//
// It refuses to start without the two things it cannot work without: the secret
// that verifies session tokens, and the CA bundle that verifies the platform's
// certificate. Falling back on either would make a broken deployment look like
// a working one, and the first tool call would be the place that discovered the
// difference.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// shutdownTimeout bounds how long a terminating pod waits for its in-flight
// calls. A bounded wait is the longest call the surface serves, so five seconds
// is a drained connection rather than a wait for a person to decide.
const shutdownTimeout = 5 * time.Second

func main() {
	var (
		bindAddr    = flag.String("bind-address", ":8090", "address to serve the MCP endpoint on")
		platformURL = flag.String("platform-url", os.Getenv("KUBECUBE_PLATFORM_URL"), "base URL of the KubeCube API the tools call")
		platformCA  = flag.String("platform-ca", os.Getenv("KUBECUBE_PLATFORM_CA"), "path to the CA bundle that verifies the platform's certificate")
		version     = flag.String("version", "dev", "version reported to clients")
	)
	flag.Parse()

	if *platformURL == "" {
		log.Fatal("no -platform-url is configured, and a surface with no platform to call cannot serve a single tool")
	}
	if *platformCA == "" {
		log.Fatal("no -platform-ca is configured; refusing to start without a way to verify the platform's certificate")
	}

	client, err := tlsClient(*platformCA)
	if err != nil {
		log.Fatalf("the platform CA could not be used: %v", err)
	}

	secret := env.MCPTokenSecret()
	if secret == "" {
		log.Fatal("no MCP_TOKEN_SECRET is configured, so no session token could be verified")
	}

	handler := mcp.Platform{
		BaseURL:      *platformURL,
		Client:       client,
		Routes:       mcp.RoutesFor(),
		AwaitTimeout: env.MCPAwaitTimeout(),
	}

	server := &mcp.Server{
		Name:        "kubecube-mcp",
		Version:     *version,
		SessionFrom: (mcp.Verifier{Secret: secret}).Session,
		Handler:     handler,
		Limiter:     mcp.NewRateLimiterFromEnv(),
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", server)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		// Ready means this process can serve its own endpoint. It does not probe
		// the platform: a readiness flap would remove the pod exactly when the
		// platform is unhealthy and the surface is still the right place for a
		// caller to learn why.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpServer := &http.Server{
		Addr:              *bindAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// Deriving request contexts from the signal context is how a bounded
		// wait is cancelled on SIGTERM: the handler's platform call sees its own
		// context end and returns instead of holding the shutdown open.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	served := make(chan error, 1)
	go func() {
		log.Printf("kubecube-mcp %s listening on %s, calling the platform at %s", *version, *bindAddr, *platformURL)
		served <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-served:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serving the MCP endpoint: %v", err)
		}
	case <-ctx.Done():
		stop()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("the MCP endpoint did not drain within %s: %v", shutdownTimeout, err)
			_ = httpServer.Close()
		}
		log.Printf("kubecube-mcp %s stopped", *version)
	}
}

// tlsClient verifies the platform with the CA the deployment mounts. There is
// no insecure fallback: a surface that accepted any certificate would be a way
// to point the session tokens it carries at another server.
func tlsClient(caPath string) (*http.Client, error) {
	bundle, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("reading the CA bundle: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		return nil, fmt.Errorf("the CA bundle at %s holds no certificate", caPath)
	}

	return &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
		},
		// A bounded wait may hold a call for 25 seconds, so the client's own
		// timeout has to be longer than the longest wait it carries.
		Timeout: 60 * time.Second,
	}, nil
}
