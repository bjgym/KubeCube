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

package cube

import (
	"fmt"

	_ "net/http/pprof"

	"github.com/kubecube-io/kubecube/pkg/clog"

	"net/http"
)

// Runnable run components after initialized
type Runnable interface {
	Run(stop <-chan struct{})
	Initialize() error
}

type Cube struct {
	*Config

	RunnableComponents map[string]Runnable
}

var _ Runnable = &Cube{}

func New(c *Config) *Cube {
	return &Cube{Config: c, RunnableComponents: make(map[string]Runnable)}
}

func (c *Cube) IntegrateWith(name string, r Runnable) {
	if name == "" {
		clog.Fatal("component name is empty")
	}

	if r == nil {
		clog.Fatal("component %s is nil", name)
	}

	if _, dup := c.RunnableComponents[name]; dup {
		clog.Fatal("component %s already set up", name)
	}

	c.RunnableComponents[name] = r
}

func (c *Cube) Run(stop <-chan struct{}) {
	if c.EnablePprof {
		go func() {
			if err := http.ListenAndServe(c.PprofAddr, nil); err != nil {
				clog.Error("unable to start pprof: %v", err.Error())
			}
		}()
	}

	for name, c := range c.RunnableComponents {
		// Run action is non blocking
		go c.Run(stop)
		clog.Info("component %s already started", name)
	}

	<-stop
}

// Initialize init all components of cube, block util initialization
// completed or error occurred.
func (c *Cube) Initialize() error {
	if len(c.RunnableComponents) < 1 {
		clog.Fatal("cube have no components to initialize")
	}

	// initialize runnable components of cube
	for name, c := range c.RunnableComponents {
		if err := c.Initialize(); err != nil {
			return fmt.Errorf("component %s initialize failed: %v", name, err)
		}
		clog.Info("component %s already initialized", name)
	}

	return nil
}
