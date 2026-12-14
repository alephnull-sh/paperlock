package githuboidc

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"gopkg.in/yaml.v3"
)

// ParseWorkflowYAML inspects a GitHub Actions workflow file strictly for
// OIDC-relevant signals (`id-token: write`, external PR triggers, and per-job
// environment gating) without attempting full static dataflow analysis.
func ParseWorkflowYAML(path string, raw []byte) (domain.WorkflowSignal, error) {
	sig := domain.WorkflowSignal{Path: path}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return sig, fmt.Errorf("parse workflow yaml %s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return sig, nil
	}

	root := doc.Content[0]
	topIDTokenWrite := false
	var jobsNode *yaml.Node

	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		vNode := root.Content[i+1]
		switch kNode.Value {
		case "on":
			parseTriggers(vNode, &sig)
		case "permissions":
			if grantsIDTokenWrite(vNode) {
				topIDTokenWrite = true
			}
		case "jobs":
			jobsNode = vNode
		}
	}

	anyJobIDToken := false
	hasJobNodes := false

	if jobsNode != nil && jobsNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(jobsNode.Content); i += 2 {
			jobBody := jobsNode.Content[i+1]
			if jobBody.Kind != yaml.MappingNode {
				continue
			}
			hasJobNodes = true
			jobHasPermissions := false
			jobPermIDToken := false
			jobEnvName := ""
			jobHasDynamicEnv := false

			for j := 0; j+1 < len(jobBody.Content); j += 2 {
				jk := jobBody.Content[j].Value
				jv := jobBody.Content[j+1]
				switch jk {
				case "permissions":
					jobHasPermissions = true
					if grantsIDTokenWrite(jv) {
						jobPermIDToken = true
					}
				case "environment":
					envName, isDynamic := extractEnvironmentName(jv)
					if isDynamic {
						jobHasDynamicEnv = true
					} else if envName != "" {
						jobEnvName = envName
						if !slices.Contains(sig.ReferencedEnvironments, envName) {
							sig.ReferencedEnvironments = append(sig.ReferencedEnvironments, envName)
						}
					}
				}
			}

			effectiveIDToken := jobPermIDToken || (!jobHasPermissions && topIDTokenWrite)
			if effectiveIDToken {
				anyJobIDToken = true
				if jobEnvName == "" || jobHasDynamicEnv {
					sig.HasUngatedIDToken = true
				} else if !slices.Contains(sig.IDTokenEnvironments, jobEnvName) {
					sig.IDTokenEnvironments = append(sig.IDTokenEnvironments, jobEnvName)
				}
			}
		}
	}

	if !hasJobNodes && topIDTokenWrite {
		anyJobIDToken = true
		sig.HasUngatedIDToken = true
	}
	sig.GrantsIDTokenWrite = anyJobIDToken
	return sig, nil
}

func parseTriggers(node *yaml.Node, sig *domain.WorkflowSignal) {
	switch node.Kind {
	case yaml.ScalarNode:
		recordTrigger(node.Value, sig)
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				recordTrigger(item.Value, sig)
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			recordTrigger(node.Content[i].Value, sig)
		}
	}
}

func recordTrigger(trigger string, sig *domain.WorkflowSignal) {
	switch strings.TrimSpace(trigger) {
	case "pull_request_target":
		sig.HasPullRequestTarget = true
	case "pull_request":
		sig.HasPullRequest = true
	case "workflow_dispatch":
		sig.HasWorkflowDispatch = true
	case "workflow_run":
		sig.HasWorkflowRun = true
	}
}

func grantsIDTokenWrite(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.ScalarNode {
		return strings.EqualFold(strings.TrimSpace(node.Value), "write-all")
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := strings.TrimSpace(node.Content[i].Value)
			v := strings.TrimSpace(node.Content[i+1].Value)
			if k == "id-token" && strings.EqualFold(v, "write") {
				return true
			}
		}
	}
	return false
}

func extractEnvironmentName(node *yaml.Node) (name string, isDynamic bool) {
	if node == nil {
		return "", false
	}
	if node.Kind == yaml.ScalarNode {
		val := strings.TrimSpace(node.Value)
		if strings.Contains(val, "${{") {
			return "", true
		}
		return val, false
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "name" && node.Content[i+1].Kind == yaml.ScalarNode {
				val := strings.TrimSpace(node.Content[i+1].Value)
				if strings.Contains(val, "${{") {
					return "", true
				}
				return val, false
			}
		}
	}
	return "", false
}
