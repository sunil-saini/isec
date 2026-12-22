package findings

import (
	"bytes"
	"strings"
	"testing"
)

func TestTextPrintsNoControlCodes(t *testing.T) {
	evil := "a\x1b[2J\x07" + string(rune(0x9b)) + "1mPASS" + string(rune(0x202e)) + "\nb"
	r := &Report{
		Findings: []Finding{
			{Tool: "sonar", Category: Code, Rule: evil, Message: evil, File: evil, Blocking: true},
			{Tool: "trivy", Category: Vuln, Rule: "CVE-1", Package: evil, Version: evil, Fixed: evil, Target: evil, Blocking: true},
		},
		Tools: []Status{{Tool: "sonar", State: Errored, Detail: evil}},
		Extra: []string{evil},
	}
	var b bytes.Buffer
	r.Text(&b, true)
	r.Footer(&b, evil, 0)
	for _, bad := range []rune{0x1b, 0x07, 0x9b, 0x202e} {
		if strings.ContainsRune(b.String(), bad) {
			t.Errorf("printed %U", bad)
		}
	}
	if r.Findings[0].File != evil {
		t.Error("cleaning for the screen changed the report itself")
	}
}
