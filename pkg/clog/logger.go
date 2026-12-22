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

package clog

import (
	"go.uber.org/zap"
)

type CubeLogger interface {
	// AddCallerSkip new cube logger with callstack skipping.
	AddCallerSkip(callerSkip int) CubeLogger

	// WithName adds some key-value pairs of context to a logger.
	// See Info for documentation on how key/value pairs work.
	WithName(name string) CubeLogger

	// WithValues adds a new element to the logger's name.
	// Successive calls with WithName continue to append
	// suffixes to the logger's name.  It's strongly recommended
	// that name segments contain only letters, digits, and hyphens
	// (see the package documentation for more information).
	WithValues(keysAndValues ...interface{}) CubeLogger

	Debug(format string, a ...interface{})

	Info(format string, a ...interface{})

	Warn(format string, a ...interface{})

	Error(format string, a ...interface{})

	Fatal(format string, a ...interface{})
}

type cubeLogger struct {
	l *zap.Logger
}

var logger CubeLogger

func Debug(format string, a ...interface{}) {
	ensureLogger().Debug(format, a...)
}

func Info(format string, a ...interface{}) {
	ensureLogger().Info(format, a...)
}

func Warn(format string, a ...interface{}) {
	ensureLogger().Warn(format, a...)
}

func Error(format string, a ...interface{}) {
	ensureLogger().Error(format, a...)
}

func Fatal(format string, a ...interface{}) {
	ensureLogger().Fatal(format, a...)
}

func WithName(name string) CubeLogger {
	return ensureLogger().WithName(name).AddCallerSkip(-1)
}

func WithValues(keysAndValues ...interface{}) CubeLogger {
	return ensureLogger().WithValues(keysAndValues).AddCallerSkip(-1)
}

// ensureLogger new default cube logger if logger is nil
func ensureLogger() CubeLogger {
	if logger == nil {
		logger = newDefaultCubeLogger()
	}
	return logger
}
