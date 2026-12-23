package tools

import (
	"regexp"
	"testing"
)

func TestImagesHaveDigests(t *testing.T) {
	pinned := regexp.MustCompile(`:[\w.-]+@sha256:[0-9a-f]{64}$`)
	for _, image := range []string{Gitleaks, Trivy, Grype, Zizmor, SonarScanner, SonarQube, Postgres, Go} {
		if !pinned.MatchString(image) {
			t.Errorf("%s has no version and digest", image)
		}
	}
}
