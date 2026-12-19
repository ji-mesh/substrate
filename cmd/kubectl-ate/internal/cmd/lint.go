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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/kubectl-ate/internal/lint"
	"go.ate.dev/substrate/internal/resources"
	"sigs.k8s.io/yaml"
)

var lintFlags struct {
	filename       string
	kind           string
	atespace       string
	untrustedInput bool
	strict         bool
	failOn         string
}

var lintCmd = &cobra.Command{
	Use:   "lint [-f <manifest>] [--kind egress-policy|actor-template]",
	Short: "Pre-flight security and policy prover for EgressPolicy and ActorTemplate manifests",
	Long: `Inspect an EgressPolicy or ActorTemplate manifest (or live cluster resource)
for policy hazards before applying it, including Lethal Trifecta / Rule-of-Two
combinations, wildcard egress paired with credential injection, cleartext HTTP
credential forwarding, ambient credential env vars, and permissive container
securityContext settings.`,
	Args: cobra.NoArgs,
	RunE: runLintManifest,
}

var lintEgressPolicyCmd = &cobra.Command{
	Use:     "egress-policy <actor-name>",
	Aliases: []string{"egress-policies"},
	Short:   "Lint the live EgressPolicy of an actor",
	Args:    exactlyOneArg("<actor-name>", "atespace"),
	RunE:    runLintLiveEgressPolicy,
}

var lintActorTemplateCmd = &cobra.Command{
	Use:     "actor-template <template-name>",
	Aliases: []string{"actor-templates"},
	Short:   "Lint a live ActorTemplate in the cluster",
	Args:    exactlyOneArg("<template-name>", "atespace"),
	RunE:    runLintLiveActorTemplate,
}

func runLintManifest(cmd *cobra.Command, _ []string) error {
	if strings.TrimSpace(lintFlags.filename) == "" {
		return usageErrorf("either pass -f <manifest> or specify a subcommand (egress-policy | actor-template)")
	}
	opts, err := buildLintOptions()
	if err != nil {
		return wrapUsageError(err)
	}
	data, err := readFileOrStdin(cmd.InOrStdin(), lintFlags.filename)
	if err != nil {
		return err
	}
	rep, err := lintManifestBytes(data, lintFlags.kind, opts)
	if err != nil {
		return fmt.Errorf("failed to lint manifest %q: %w", lintFlags.filename, err)
	}
	return emitLintReport(cmd.OutOrStdout(), rep, opts)
}

func runLintLiveEgressPolicy(cmd *cobra.Command, args []string) error {
	opts, err := buildLintOptions()
	if err != nil {
		return wrapUsageError(err)
	}
	ctx := cmd.Context()
	apiClient, err := newAPIClient(cmd)
	if err != nil {
		return fmt.Errorf("failed to connect to ate-api-server: %w", err)
	}
	defer apiClient.Close()

	actor := &ateapi.ObjectRef{Atespace: lintFlags.atespace, Name: args[0]}
	pol, err := apiClient.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{
		Actor: actor,
		Name:  resources.SingletonName,
	})
	if err != nil {
		return fmt.Errorf("failed to get egress policy for actor %q in atespace %q: %w", args[0], lintFlags.atespace, err)
	}
	rep := lint.LintEgressPolicy(pol, opts)
	return emitLintReport(cmd.OutOrStdout(), rep, opts)
}

func runLintLiveActorTemplate(cmd *cobra.Command, args []string) error {
	opts, err := buildLintOptions()
	if err != nil {
		return wrapUsageError(err)
	}
	ctx := cmd.Context()
	apiClient, err := newAPIClient(cmd)
	if err != nil {
		return fmt.Errorf("failed to connect to ate-api-server: %w", err)
	}
	defer apiClient.Close()

	tmpl, err := apiClient.GetActorTemplate(ctx, &ateapi.GetActorTemplateRequest{
		ActorTemplate: &ateapi.ObjectRef{Atespace: lintFlags.atespace, Name: args[0]},
	})
	if err != nil {
		return fmt.Errorf("failed to get actor template %q in atespace %q: %w", args[0], lintFlags.atespace, err)
	}
	rep := lint.LintActorTemplate(tmpl, opts)
	return emitLintReport(cmd.OutOrStdout(), rep, opts)
}

func buildLintOptions() (lint.Options, error) {
	failOn, err := lint.ParseSeverity(lintFlags.failOn)
	if err != nil {
		return lint.Options{}, err
	}
	return lint.Options{
		UntrustedInput: lintFlags.untrustedInput,
		FailOn:         failOn,
	}, nil
}

func lintManifestBytes(data []byte, kindHint string, opts lint.Options) (lint.Report, error) {
	kind, err := resolveManifestKind(data, kindHint)
	if err != nil {
		return lint.Report{}, err
	}
	switch kind {
	case "egress-policy":
		pol, err := egressPolicyFromManifest(data)
		if err != nil {
			return lint.Report{}, err
		}
		return lint.LintEgressPolicy(pol, opts), nil
	case "actor-template":
		tmpl, err := actorTemplateFromManifest(data)
		if err != nil {
			return lint.Report{}, err
		}
		return lint.LintActorTemplate(tmpl, opts), nil
	default:
		return lint.Report{}, fmt.Errorf("unsupported kind %q (want egress-policy or actor-template)", kind)
	}
}

func resolveManifestKind(data []byte, kindHint string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(kindHint))
	switch norm {
	case "egress-policy", "egresspolicy":
		return "egress-policy", nil
	case "actor-template", "actortemplate":
		return "actor-template", nil
	case "":
	default:
		return "", fmt.Errorf("invalid --kind %q (want egress-policy or actor-template)", kindHint)
	}

	jsonData, err := manifestToJSON(data)
	if err != nil {
		return "", err
	}
	var fields map[string]any
	if err := json.Unmarshal(jsonData, &fields); err != nil {
		return "", fmt.Errorf("manifest root must be an object: %w", err)
	}
	if _, hasRules := fields["rules"]; hasRules {
		return "egress-policy", nil
	}
	for _, key := range []string{"containers", "resources", "goldenEgressPolicy", "golden_egress_policy"} {
		if _, ok := fields[key]; ok {
			return "actor-template", nil
		}
	}
	return "", errors.New("unable to infer manifest kind; pass --kind egress-policy or --kind actor-template")
}

func emitLintReport(out io.Writer, rep lint.Report, _ lint.Options) error {
	if err := printLintReport(out, rep, outputFmt); err != nil {
		return err
	}
	if lintFlags.strict && rep.Blocked {
		return fmt.Errorf("policy lint failed: %d blocking finding(s) at severity >= %s", rep.Summary.Blocking, rep.FailOn)
	}
	return nil
}

func printLintReport(out io.Writer, rep lint.Report, format string) error {
	switch format {
	case "json":
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		_, err = out.Write(append(b, '\n'))
		return err
	case "yaml":
		b, err := yaml.Marshal(rep)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	case "table":
		if len(rep.Findings) == 0 {
			_, err := fmt.Fprintf(out, "PASS: 0 policy findings (failOn=%s)\n", rep.FailOn)
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "CODE\tSEVERITY\tRESOURCE\tFIELD\tMESSAGE")
		for _, f := range rep.Findings {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", f.Code, f.Severity, f.Resource, f.Field, f.Message)
		}
		return w.Flush()
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func init() {
	lintCmd.Flags().StringVarP(&lintFlags.filename, "filename", "f", "", "manifest file holding an EgressPolicy or ActorTemplate, or - for stdin")
	lintCmd.Flags().StringVar(&lintFlags.kind, "kind", "", "explicit manifest kind when using -f: egress-policy or actor-template")
	lintCmd.Flags().BoolVar(&lintFlags.untrustedInput, "untrusted-input", false, "assert that the actor processes untrusted external content (checks Lethal Trifecta / Rule-of-Two)")
	lintCmd.Flags().BoolVar(&lintFlags.strict, "strict", false, "exit non-zero when findings meet or exceed --fail-on severity")
	lintCmd.Flags().StringVar(&lintFlags.failOn, "fail-on", string(lint.SeverityHigh), "minimum blocking severity for --strict: critical, high, or medium")

	lintEgressPolicyCmd.Flags().StringVarP(&lintFlags.atespace, "atespace", "a", "", "the actor's atespace")
	lintEgressPolicyCmd.Flags().BoolVar(&lintFlags.untrustedInput, "untrusted-input", false, "assert that the actor processes untrusted external content")
	lintEgressPolicyCmd.Flags().BoolVar(&lintFlags.strict, "strict", false, "exit non-zero when findings meet or exceed --fail-on severity")
	lintEgressPolicyCmd.Flags().StringVar(&lintFlags.failOn, "fail-on", string(lint.SeverityHigh), "minimum blocking severity for --strict: critical, high, or medium")
	lintCmd.AddCommand(lintEgressPolicyCmd)

	lintActorTemplateCmd.Flags().StringVarP(&lintFlags.atespace, "atespace", "a", "", "the actor-template's atespace")
	lintActorTemplateCmd.Flags().BoolVar(&lintFlags.untrustedInput, "untrusted-input", false, "assert that the actor processes untrusted external content")
	lintActorTemplateCmd.Flags().BoolVar(&lintFlags.strict, "strict", false, "exit non-zero when findings meet or exceed --fail-on severity")
	lintActorTemplateCmd.Flags().StringVar(&lintFlags.failOn, "fail-on", string(lint.SeverityHigh), "minimum blocking severity for --strict: critical, high, or medium")
	lintCmd.AddCommand(lintActorTemplateCmd)

	rootCmd.AddCommand(lintCmd)
}
