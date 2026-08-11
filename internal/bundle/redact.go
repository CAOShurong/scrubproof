package bundle

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type redactionRule struct {
	id          string
	re          *regexp.Regexp
	secretGroup int
}

type Redactor struct {
	rules    []redactionRule
	labels   map[string]map[string]string
	sequence map[string]int
}

func NewRedactor(cfg RedactionConfig) (*Redactor, error) {
	rules := []redactionRule{
		{id: "private_key", re: regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----`)},
		{id: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
		{id: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
		{id: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{id: "stripe_key", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
		{id: "prefixed_api_key", re: regexp.MustCompile(`\b(?:sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35})\b`)},
		{id: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
		{id: "bearer_token", re: regexp.MustCompile(`(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/-]{16,}={0,2})`), secretGroup: 2},
		{id: "url_credentials", re: regexp.MustCompile(`(?i)(https?://)([^:/\s]+:[^@\s/]+)(@)`), secretGroup: 2},
		{id: "sensitive_assignment", re: regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)[ \t]*["']?[ \t]*[:=][ \t]*["']?)([^\s,"';]{4,})`), secretGroup: 2},
		{id: "windows_home", re: regexp.MustCompile(`(?i)\b[A-Z]:\\Users\\[^\\\r\n/]+`)},
		{id: "unix_home", re: regexp.MustCompile(`/(?:home|Users)/[^/\s]+`)},
	}
	emails := cfg.Emails == nil || *cfg.Emails
	if emails {
		rules = append(rules, redactionRule{id: "email", re: regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)})
	}
	if cfg.IPAddresses {
		rules = append(rules, redactionRule{id: "ip_address", re: regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)})
	}
	for _, custom := range cfg.Custom {
		re, err := regexp.Compile(custom.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile custom rule %q: %w", custom.ID, err)
		}
		rules = append(rules, redactionRule{id: "custom_" + custom.ID, re: re})
	}
	return &Redactor{
		rules:    rules,
		labels:   make(map[string]map[string]string),
		sequence: make(map[string]int),
	}, nil
}

func (r *Redactor) Redact(input string) (string, map[string]int) {
	counts := make(map[string]int)
	output := input
	for _, rule := range r.rules {
		output = rule.re.ReplaceAllStringFunc(output, func(match string) string {
			indices := rule.re.FindStringSubmatchIndex(match)
			if len(indices) < 2 {
				return match
			}
			start, end := indices[0], indices[1]
			if rule.secretGroup > 0 {
				base := rule.secretGroup * 2
				if base+1 >= len(indices) || indices[base] < 0 {
					return match
				}
				start, end = indices[base], indices[base+1]
			}
			secret := match[start:end]
			if strings.Contains(secret, "[REDACTED:") {
				return match
			}
			counts[rule.id]++
			return match[:start] + r.placeholder(rule.id, secret) + match[end:]
		})
	}
	return output, counts
}

func (r *Redactor) placeholder(ruleID, secret string) string {
	values := r.labels[ruleID]
	if values == nil {
		values = make(map[string]string)
		r.labels[ruleID] = values
	}
	if label, exists := values[secret]; exists {
		return label
	}
	r.sequence[ruleID]++
	label := fmt.Sprintf("[REDACTED:%s:%d]", ruleID, r.sequence[ruleID])
	values[secret] = label
	return label
}

func (r *Redactor) ResidualFindings(input string) []string {
	set := make(map[string]struct{})
	for _, rule := range r.rules {
		for _, match := range rule.re.FindAllString(input, -1) {
			if !strings.Contains(match, "[REDACTED:") {
				set[rule.id] = struct{}{}
			}
		}
	}
	findings := make([]string, 0, len(set))
	for id := range set {
		findings = append(findings, id)
	}
	sort.Strings(findings)
	return findings
}
