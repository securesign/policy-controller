//
// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// This file carries a downstream-only (RHTAS) addition: OpenTelemetry tracing
// startup for the policy-controller webhook. It is deliberately kept in a
// dedicated file so the customization is easy to identify and causes minimal
// conflicts in files maintained upstream.

package main

import (
	"context"
	"flag"
	"net/http"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/securesign/sigstore-observability-instrumentation/tracing"
	"knative.dev/pkg/logging"
	"sigs.k8s.io/release-utils/version"
)

var tracingConfig = tracing.DefaultConfig()

func init() {
	tracingConfig.AddFlags(flag.CommandLine)
}

// setupTracingOrDie initializes OpenTelemetry tracing from the --tracing-*
// flags and registers the SDK globally. The knative webhook server wraps its
// handler with otelhttp using the global tracer provider, so every incoming
// admission request gets a server span without further changes here. The
// default HTTP transports used for outgoing requests are wrapped as well, so
// TUF trust material fetches (via http.DefaultTransport) and registry access
// (go-containerregistry's remote.DefaultTransport) create client spans and
// propagate the trace context. Everything is a no-op when tracing is disabled
// (the default). Pending spans are flushed when the context is canceled,
// i.e. when the shutdown signal arrives.
func setupTracingOrDie(ctx context.Context) {
	shutdownTracing, err := tracing.Setup(
		ctx,
		tracingConfig,
		tracing.WithServiceName("policy-controller-webhook"),
		tracing.WithServiceVersion(version.GetVersionInfo().GitVersion),
	)
	if err != nil {
		logging.FromContext(ctx).Fatalf("failed to initialize tracing: %v", err)
	}

	http.DefaultTransport = tracing.NewTransport(http.DefaultTransport)
	remote.DefaultTransport = tracing.NewTransport(remote.DefaultTransport)

	// Flush pending spans on shutdown. sharedmain keeps draining the
	// webhook server for its grace period after the context is canceled,
	// which comfortably covers the flush timeout below.
	go func() {
		<-ctx.Done()
		// WithoutCancel keeps the logger in the context while detaching
		// from the already-canceled parent, so the flush can still run.
		flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(flushCtx); err != nil {
			logging.FromContext(ctx).Errorf("error shutting down tracing: %v", err)
		}
	}()
}
