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

package lint

import (
	"slices"
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
)

func TestLintEgressPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		policy    *ateapi.EgressPolicy
		opts      Options
		wantPass  bool
		wantCodes []string
	}{
		{
			name: "least privilege pinned https without creds passes",
			policy: &ateapi.EgressPolicy{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "default"},
				Rules: []*ateapi.EgressRule{
					{
						Https: &ateapi.HttpsRule{
							Hostnames: []string{"api.anthropic.com", "api.openai.com"},
							Ports:     &ateapi.Ports{Numbers: []int32{443}},
						},
					},
				},
			},
			opts:     Options{FailOn: SeverityHigh},
			wantPass: true,
		},
		{
			name: "wildcard egress with credential injection triggers critical trifecta finding",
			policy: &ateapi.EgressPolicy{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "default"},
				Rules: []*ateapi.EgressRule{
					{
						Https: &ateapi.HttpsRule{
							Hostnames: []string{"*"},
							Ports:     &ateapi.Ports{All: &ateapi.AllPorts{}},
							Effects: &ateapi.HttpRuleEffects{
								ReplaceHeaders: []*ateapi.CredentialHeader{
									{
										Header:        "Authorization",
										Prefix:        "Bearer ",
										CredentialUri: "ate-secret://k8s-credential-provider/default/forgejo-pat",
									},
								},
							},
						},
					},
				},
			},
			opts:      Options{UntrustedInput: true, FailOn: SeverityHigh},
			wantPass:  false,
			wantCodes: []string{CodeWildcardOrAllPortsEgress, CodeTrifectaCombination},
		},
		{
			name: "cleartext http credential injection flagged",
			policy: &ateapi.EgressPolicy{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "default"},
				Rules: []*ateapi.EgressRule{
					{
						Http: &ateapi.HttpRule{
							Hostnames: []string{"internal.example.com"},
							Effects: &ateapi.HttpRuleEffects{
								ReplaceHeaders: []*ateapi.CredentialHeader{
									{
										Header:   "Authorization",
										ActorJwt: &ateapi.ActorJwtSource{},
									},
								},
							},
						},
					},
				},
			},
			opts:      Options{FailOn: SeverityHigh},
			wantPass:  false,
			wantCodes: []string{CodeCleartextCredential},
		},
		{
			name: "untrusted input with pinned https credential injection emits medium review finding",
			policy: &ateapi.EgressPolicy{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "default"},
				Rules: []*ateapi.EgressRule{
					{
						Https: &ateapi.HttpsRule{
							Hostnames: []string{"api.github.com"},
							Ports:     &ateapi.Ports{Numbers: []int32{443}},
							Effects: &ateapi.HttpRuleEffects{
								ReplaceHeaders: []*ateapi.CredentialHeader{
									{
										Header:        "Authorization",
										Prefix:        "Bearer ",
										CredentialUri: "ate-secret://k8s-credential-provider/default/github-token",
									},
								},
							},
						},
					},
				},
			},
			opts:      Options{UntrustedInput: true, FailOn: SeverityHigh},
			wantPass:  true,
			wantCodes: []string{CodeTrifectaCombination},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := LintEgressPolicy(tc.policy, tc.opts)
			if rep.Passed != tc.wantPass {
				t.Errorf("Passed = %v, want %v (findings=%+v)", rep.Passed, tc.wantPass, rep.Findings)
			}
			var gotCodes []string
			for _, f := range rep.Findings {
				gotCodes = append(gotCodes, f.Code)
			}
			for _, wantCode := range tc.wantCodes {
				if !slices.Contains(gotCodes, wantCode) {
					t.Errorf("expected finding code %q in %v", wantCode, gotCodes)
				}
			}
		})
	}
}

func TestLintActorTemplate(t *testing.T) {
	t.Parallel()

	zeroUID := int32(0)
	nonZeroUID := int32(1000)

	tests := []struct {
		name      string
		tmpl      *ateapi.ActorTemplate
		opts      Options
		wantPass  bool
		wantCodes []string
	}{
		{
			name: "hardened non-root actor template without ambient secrets passes",
			tmpl: &ateapi.ActorTemplate{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "hardened"},
				Containers: []*ateapi.Container{
					{
						Name:  "agent",
						Image: "ghcr.io/example/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						Env: []*ateapi.EnvVar{
							{Name: "API_TOKEN_FILE", Value: "/var/run/secrets/token"},
						},
						SecurityContext: &ateapi.SecurityContext{
							RunAsUser: &nonZeroUID,
						},
					},
				},
			},
			opts:     Options{FailOn: SeverityHigh},
			wantPass: true,
		},
		{
			name: "ambient token env plus wildcard golden egress and root triggers findings",
			tmpl: &ateapi.ActorTemplate{
				Metadata: &ateapi.ResourceMetadata{Atespace: "team-a", Name: "risky"},
				Containers: []*ateapi.Container{
					{
						Name:  "agent",
						Image: "ghcr.io/example/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						Env: []*ateapi.EnvVar{
							{Name: "GITHUB_TOKEN", Value: "placeholder-value"},
						},
						SecurityContext: &ateapi.SecurityContext{
							RunAsUser:    &zeroUID,
							Capabilities: &ateapi.Capabilities{Add: []string{"SYS_CHROOT"}},
						},
					},
				},
				GoldenEgressPolicy: &ateapi.EgressPolicyTemplate{
					Rules: []*ateapi.EgressRule{
						{
							Https: &ateapi.HttpsRule{
								Hostnames: []string{"*"},
								Ports:     &ateapi.Ports{All: &ateapi.AllPorts{}},
							},
						},
					},
				},
			},
			opts:      Options{UntrustedInput: true, FailOn: SeverityHigh},
			wantPass:  false,
			wantCodes: []string{CodeAmbientEnvCredential, CodePermissiveContainerSec, CodeWildcardOrAllPortsEgress, CodeTrifectaCombination},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := LintActorTemplate(tc.tmpl, tc.opts)
			if rep.Passed != tc.wantPass {
				t.Errorf("Passed = %v, want %v (findings=%+v)", rep.Passed, tc.wantPass, rep.Findings)
			}
			var gotCodes []string
			for _, f := range rep.Findings {
				gotCodes = append(gotCodes, f.Code)
			}
			for _, wantCode := range tc.wantCodes {
				if !slices.Contains(gotCodes, wantCode) {
					t.Errorf("expected finding code %q in %v", wantCode, gotCodes)
				}
			}
		})
	}
}
