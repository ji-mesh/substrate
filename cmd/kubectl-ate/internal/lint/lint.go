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

// Package lint evaluates Agent Substrate manifests (EgressPolicy and
// ActorTemplate) for pre-flight security hazards such as Lethal Trifecta /
// Rule-of-Two combinations, wildcard egress with credential injection,
// cleartext HTTP credential forwarding, and ambient sandbox credentials.
package lint

import (
	"fmt"
	"strings"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/egresspolicy"
)

// Severity ranks the risk level of a policy lint finding.
type Severity string

const (
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rule codes emitted by the Substrate pre-flight policy linter.
const (
	CodeTrifectaCombination      = "SUB-LINT-001"
	CodeCleartextCredential      = "SUB-LINT-002"
	CodeWildcardOrAllPortsEgress = "SUB-LINT-003"
	CodeAmbientEnvCredential     = "SUB-LINT-004"
	CodePermissiveContainerSec   = "SUB-LINT-005"
	CodeInvalidEgressPolicy      = "SUB-LINT-006"
)

// Options configures policy lint evaluation.
type Options struct {
	// UntrustedInput asserts that the workload processes untrusted external
	// content (web pages, emails, webhooks, issues), completing the third
	// Rule-of-Two / Lethal Trifecta pillar when combined with sensitive
	// credentials and broad outbound egress.
	UntrustedInput bool
	// FailOn sets the minimum severity considered blocking. Empty defaults to
	// SeverityHigh.
	FailOn Severity
}

// Finding describes one security or hygiene finding detected in a manifest.
type Finding struct {
	Code        string   `json:"code" yaml:"code"`
	Severity    Severity `json:"severity" yaml:"severity"`
	Resource    string   `json:"resource" yaml:"resource"`
	Field       string   `json:"field" yaml:"field"`
	Message     string   `json:"message" yaml:"message"`
	Remediation string   `json:"remediation" yaml:"remediation"`
	Pillars     []string `json:"pillars,omitempty" yaml:"pillars,omitempty"`
}

// Summary counts findings by severity.
type Summary struct {
	Total    int `json:"total" yaml:"total"`
	Blocking int `json:"blocking" yaml:"blocking"`
	Critical int `json:"critical" yaml:"critical"`
	High     int `json:"high" yaml:"high"`
	Medium   int `json:"medium" yaml:"medium"`
}

// Report aggregates lint findings for one or more Substrate resources.
type Report struct {
	Passed   bool      `json:"passed" yaml:"passed"`
	Blocked  bool      `json:"blocked" yaml:"blocked"`
	FailOn   Severity  `json:"failOn,omitempty" yaml:"failOn,omitempty"`
	Summary  Summary   `json:"summary" yaml:"summary"`
	Findings []Finding `json:"findings" yaml:"findings"`
}

// ParseSeverity parses a severity string ("medium", "high", "critical").
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "high":
		return SeverityHigh, nil
	case "medium":
		return SeverityMedium, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("invalid severity %q (want critical, high, or medium)", raw)
	}
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

// LintEgressPolicy evaluates an EgressPolicy against pre-flight safety rules.
func LintEgressPolicy(policy *ateapi.EgressPolicy, opts Options) Report {
	resName := formatResourceLabel("EgressPolicy", policy.GetMetadata())
	findings := lintEgressRules(resName, "rules", policy, opts)
	return finalizeReport(findings, opts)
}

// LintActorTemplate evaluates an ActorTemplate (containers, ambient env vars,
// securityContext, and golden_egress_policy) for pre-flight safety hazards.
func LintActorTemplate(tmpl *ateapi.ActorTemplate, opts Options) Report {
	if tmpl == nil {
		return finalizeReport(nil, opts)
	}
	resName := formatResourceLabel("ActorTemplate", tmpl.GetMetadata())
	var findings []Finding

	var hasAmbientSecret bool
	for i, c := range tmpl.Containers {
		if c == nil {
			continue
		}
		baseField := fmt.Sprintf("containers[%d]", i)
		for j, env := range c.Env {
			if env == nil {
				continue
			}
			if looksLikeAmbientCredentialEnv(env.Name, env.Value) {
				hasAmbientSecret = true
				findings = append(findings, Finding{
					Code:        CodeAmbientEnvCredential,
					Severity:    SeverityHigh,
					Resource:    resName,
					Field:       fmt.Sprintf("%s.env[%d](%s)", baseField, j, env.Name),
					Message:     fmt.Sprintf("container %q sets secret-bearing env var %q inside the sandbox", c.Name, env.Name),
					Remediation: "Remove ambient credentials from container env and inject them out-of-band via EgressPolicy effects.replace_headers + credential_uri.",
					Pillars:     []string{"private_credentials"},
				})
			}
		}
		if sc := c.SecurityContext; sc != nil {
			if sc.RunAsUser != nil && *sc.RunAsUser == 0 {
				findings = append(findings, Finding{
					Code:        CodePermissiveContainerSec,
					Severity:    SeverityMedium,
					Resource:    resName,
					Field:       baseField + ".security_context.run_as_user",
					Message:     fmt.Sprintf("container %q runs explicitly as UID 0 (root)", c.Name),
					Remediation: "Run workloads as a non-zero UID/GID when root inside the sandbox is unnecessary.",
				})
			}
			if caps := sc.Capabilities; caps != nil && len(caps.Add) > 0 {
				findings = append(findings, Finding{
					Code:        CodePermissiveContainerSec,
					Severity:    SeverityHigh,
					Resource:    resName,
					Field:       baseField + ".security_context.capabilities.add",
					Message:     fmt.Sprintf("container %q adds Linux capabilities (%s)", c.Name, strings.Join(caps.Add, ", ")),
					Remediation: "Drop ALL capabilities and avoid adding extra Linux capabilities unless required.",
				})
			}
		}
	}

	if gep := tmpl.GoldenEgressPolicy; gep != nil {
		synthetic := &ateapi.EgressPolicy{
			Metadata: tmpl.GetMetadata(),
			Rules:    gep.Rules,
		}
		goldenFindings := lintEgressRules(resName, "golden_egress_policy.rules", synthetic, opts)
		findings = append(findings, goldenFindings...)
		if hasAmbientSecret && hasBroadEgress(gep.Rules) && opts.UntrustedInput {
			findings = append(findings, Finding{
				Code:        CodeTrifectaCombination,
				Severity:    SeverityCritical,
				Resource:    resName,
				Field:       "containers[].env + golden_egress_policy",
				Message:     "ActorTemplate combines ambient sandbox credentials, broad golden egress, and untrusted input",
				Remediation: "Remove ambient env credentials and restrict golden_egress_policy to pinned HTTPS hosts.",
				Pillars:     []string{"private_credentials", "broad_egress", "untrusted_input"},
			})
		}
	}

	return finalizeReport(findings, opts)
}

func lintEgressRules(resName, fieldPrefix string, policy *ateapi.EgressPolicy, opts Options) []Finding {
	if policy == nil {
		return nil
	}
	var findings []Finding

	if _, compileErrs := egresspolicy.Compile(policy); len(compileErrs) > 0 {
		for _, ce := range compileErrs {
			findings = append(findings, Finding{
				Code:        CodeInvalidEgressPolicy,
				Severity:    SeverityHigh,
				Resource:    resName,
				Field:       fieldPrefix,
				Message:     ce.Error(),
				Remediation: "Fix malformed hostname patterns or port ranges before applying the policy.",
			})
		}
	}

	var anyCredentialInjection bool
	var anyBroadEgress bool

	for i, rule := range policy.Rules {
		if rule == nil {
			continue
		}
		ruleField := fmt.Sprintf("%s[%d]", fieldPrefix, i)
		proto, hosts, ports, hasCreds, credCleartext := inspectEgressRule(rule)
		if hasCreds {
			anyCredentialInjection = true
		}
		if credCleartext {
			findings = append(findings, Finding{
				Code:        CodeCleartextCredential,
				Severity:    SeverityHigh,
				Resource:    resName,
				Field:       ruleField + ".http.effects.replace_headers",
				Message:     "HTTP rule injects credentials over cleartext HTTP instead of TLS-protected HTTPS",
				Remediation: "Switch this rule from `http` to `https` so credentials are never forwarded over unencrypted HTTP.",
				Pillars:     []string{"private_credentials"},
			})
		}

		broadHost, wildcardHost := classifyHostScope(hosts)
		allPorts := ports != nil && ports.All != nil
		if wildcardHost || allPorts {
			anyBroadEgress = true
			findings = append(findings, Finding{
				Code:        CodeWildcardOrAllPortsEgress,
				Severity:    SeverityHigh,
				Resource:    resName,
				Field:       ruleField + "." + proto,
				Message:     fmt.Sprintf("%s rule allows overly broad egress (wildcardHost=%t, allPorts=%t, matched=%q)", proto, wildcardHost, allPorts, broadHost),
				Remediation: "Replace wildcard `*` or `ports.all` with explicit FQDN hostnames and specific port numbers (e.g., 443).",
				Pillars:     []string{"broad_egress"},
			})
		}

		if hasCreds && (wildcardHost || allPorts) {
			findings = append(findings, Finding{
				Code:        CodeTrifectaCombination,
				Severity:    SeverityCritical,
				Resource:    resName,
				Field:       ruleField,
				Message:     fmt.Sprintf("%s rule combines credential injection with broad egress (%q / allPorts=%t), enabling credential exfiltration to arbitrary destinations", proto, broadHost, allPorts),
				Remediation: "Bind credential injection strictly to exact destination FQDNs and explicit ports (never `*` or `ports.all`).",
				Pillars:     []string{"private_credentials", "broad_egress"},
			})
		}
	}

	if opts.UntrustedInput && anyCredentialInjection && anyBroadEgress {
		findings = append(findings, Finding{
			Code:        CodeTrifectaCombination,
			Severity:    SeverityCritical,
			Resource:    resName,
			Field:       fieldPrefix,
			Message:     "policy violates Rule-of-Two / Lethal Trifecta: untrusted external input + credential injection + broad outbound egress",
			Remediation: "Split untrusted ingestion and credentialed egress into separate actors, or narrow egress to fixed non-exfiltrating endpoints.",
			Pillars:     []string{"untrusted_input", "private_credentials", "broad_egress"},
		})
	} else if opts.UntrustedInput && anyCredentialInjection && len(policy.Rules) > 0 {
		findings = append(findings, Finding{
			Code:        CodeTrifectaCombination,
			Severity:    SeverityMedium,
			Resource:    resName,
			Field:       fieldPrefix,
			Message:     "workload handles untrusted external input while EgressPolicy injects credentials; verify destination hosts cannot reflect/exfiltrate data",
			Remediation: "Confirm allowlisted hosts are strictly non-exfiltrating or separate untrusted ingestion from credential-injected egress.",
			Pillars:     []string{"untrusted_input", "private_credentials"},
		})
	}

	return findings
}

func inspectEgressRule(rule *ateapi.EgressRule) (proto string, hosts []string, ports *ateapi.Ports, hasCreds, credCleartext bool) {
	switch {
	case rule.Http != nil:
		hasCreds = rule.Http.Effects != nil && len(rule.Http.Effects.ReplaceHeaders) > 0
		return "http", rule.Http.Hostnames, rule.Http.Ports, hasCreds, hasCreds
	case rule.Https != nil:
		hasHeaderCreds := rule.Https.Effects != nil && len(rule.Https.Effects.ReplaceHeaders) > 0
		hasCertCreds := rule.Https.TlsEffects != nil && rule.Https.TlsEffects.ClientCertificate != nil
		return "https", rule.Https.Hostnames, rule.Https.Ports, hasHeaderCreds || hasCertCreds, false
	case rule.TlsPassthrough != nil:
		return "tls_passthrough", rule.TlsPassthrough.Hostnames, rule.TlsPassthrough.Ports, false, false
	default:
		return "unknown", nil, nil, false, false
	}
}

func hasBroadEgress(rules []*ateapi.EgressRule) bool {
	for _, r := range rules {
		if r == nil {
			continue
		}
		_, hosts, ports, _, _ := inspectEgressRule(r)
		_, wildcard := classifyHostScope(hosts)
		if wildcard || (ports != nil && ports.All != nil) {
			return true
		}
	}
	return false
}

func classifyHostScope(hosts []string) (matched string, broad bool) {
	for _, h := range hosts {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm == "*" {
			return norm, true
		}
		if strings.HasPrefix(norm, "*.") && strings.Count(norm, ".") == 1 {
			return norm, true
		}
	}
	return "", false
}

func looksLikeAmbientCredentialEnv(name, value string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	for _, safeSuffix := range []string{"_FILE", "_PATH", "_ADDR", "_URL", "_URI", "_PORT", "_HOST", "_HEADER", "_ENABLED", "_MODE", "_REF", "_SCOPE"} {
		if strings.HasSuffix(upper, safeSuffix) {
			return false
		}
	}
	if strings.TrimSpace(value) == "" {
		return false
	}
	for _, marker := range []string{"SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_TOKEN", "BEARER_TOKEN", "_TOKEN", "CREDENTIAL"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func formatResourceLabel(kind string, meta *ateapi.ResourceMetadata) string {
	if meta == nil {
		return kind
	}
	if meta.Atespace != "" && meta.Name != "" {
		return fmt.Sprintf("%s(%s/%s)", kind, meta.Atespace, meta.Name)
	}
	if meta.Name != "" {
		return fmt.Sprintf("%s(%s)", kind, meta.Name)
	}
	return kind
}

func finalizeReport(findings []Finding, opts Options) Report {
	if findings == nil {
		findings = []Finding{}
	}
	failOn := opts.FailOn
	if failOn == "" {
		failOn = SeverityHigh
	}
	summary := Summary{Total: len(findings)}
	blocked := false
	minRank := severityRank(failOn)
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			summary.Critical++
		case SeverityHigh:
			summary.High++
		case SeverityMedium:
			summary.Medium++
		}
		if severityRank(f.Severity) >= minRank {
			summary.Blocking++
			blocked = true
		}
	}
	return Report{
		Passed:   !blocked,
		Blocked:  blocked,
		FailOn:   failOn,
		Summary:  summary,
		Findings: findings,
	}
}
