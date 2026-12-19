// Copyright 2026 The Agent Substrate Authors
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

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"go.ate.dev/substrate/cmd/kubectl-ate/internal/lint"
)

func resetLintFlags(t *testing.T) {
	t.Helper()
	resetRootFlags(t)
	lintFlags.filename = ""
	lintFlags.kind = ""
	lintFlags.atespace = ""
	lintFlags.untrustedInput = false
	lintFlags.strict = false
	lintFlags.failOn = string(lint.SeverityHigh)
	outputFmt = "table"
	for _, cmd := range []*pflag.FlagSet{lintCmd.Flags(), lintEgressPolicyCmd.Flags(), lintActorTemplateCmd.Flags()} {
		cmd.VisitAll(func(f *pflag.Flag) { f.Changed = false })
	}
}

func TestLintCommandOfflineManifests(t *testing.T) {
	t.Cleanup(func() { resetLintFlags(t) })

	dir := t.TempDir()
	safePolicyPath := filepath.Join(dir, "safe-egress.yaml")
	if err := os.WriteFile(safePolicyPath, []byte(`rules:
  - https:
      hostnames: ["api.anthropic.com"]
      ports:
        numbers: [443]
`), 0o600); err != nil {
		t.Fatal(err)
	}

	riskyPolicyPath := filepath.Join(dir, "risky-egress.yaml")
	if err := os.WriteFile(riskyPolicyPath, []byte(`metadata:
  atespace: team-a
  name: default
rules:
  - https:
      hostnames: ["*"]
      ports:
        all: {}
      effects:
        replace_headers:
          - header: Authorization
            prefix: "Bearer "
            credential_uri: ate-secret://k8s-credential-provider/default/forgejo-pat
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"lint", "-f", safePolicyPath, "--strict"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("safe policy failed strict lint: %v (%s)", err, out.String())
	}
	if !strings.Contains(out.String(), "PASS:") {
		t.Errorf("expected PASS output, got %q", out.String())
	}

	out.Reset()
	resetLintFlags(t)
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"lint", "-f", riskyPolicyPath, "--untrusted-input", "--strict", "-o", "json"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatalf("expected strict lint failure for wildcard+creds policy, got nil (%s)", out.String())
	}

	var rep lint.Report
	if decErr := json.Unmarshal(out.Bytes(), &rep); decErr != nil {
		t.Fatalf("failed to parse json output: %v (%s)", decErr, out.String())
	}
	if rep.Passed || !rep.Blocked {
		t.Errorf("expected blocked report, got passed=%v blocked=%v", rep.Passed, rep.Blocked)
	}
	if rep.Summary.Critical == 0 {
		t.Errorf("expected critical finding in summary, got %+v", rep.Summary)
	}
}
