package bundle

import (
	"strings"
	"testing"
)

func TestRedactorRemovesKnownSecretsAndPreservesCorrelation(t *testing.T) {
	redactor, err := NewRedactor(RedactionConfig{Emails: boolPointer(true), IPAddresses: true})
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		"token=ghp_abcdefghijklmnopqrstuvwxyz123456",
		"again ghp_abcdefghijklmnopqrstuvwxyz123456",
		"home=C:\\Users\\Alice\\project",
		"mail alice@example.com from 192.168.1.8",
	}, "\n")
	output, counts := redactor.Redact(input)
	for _, sensitive := range []string{"ghp_abcdefghijklmnopqrstuvwxyz123456", "Alice", "alice@example.com", "192.168.1.8"} {
		if strings.Contains(output, sensitive) {
			t.Fatalf("output still contains %q: %s", sensitive, output)
		}
	}
	if strings.Count(output, "[REDACTED:github_token:1]") != 2 {
		t.Fatalf("expected correlated token placeholders, got: %s", output)
	}
	if counts["github_token"] != 2 || counts["windows_home"] != 1 || counts["email"] != 1 || counts["ip_address"] != 1 {
		t.Fatalf("unexpected counts: %#v", counts)
	}
	if findings := redactor.ResidualFindings(output); len(findings) != 0 {
		t.Fatalf("unexpected residual findings: %v", findings)
	}
}

func TestCustomRuleUsesRE2AndRedacts(t *testing.T) {
	redactor, err := NewRedactor(RedactionConfig{Custom: []CustomRule{{ID: "customer", Pattern: `CUST-[0-9]{6}`}}})
	if err != nil {
		t.Fatal(err)
	}
	output, counts := redactor.Redact("customer CUST-123456")
	if strings.Contains(output, "CUST-123456") || counts["custom_customer"] != 1 {
		t.Fatalf("custom rule did not redact: %q %#v", output, counts)
	}
}
