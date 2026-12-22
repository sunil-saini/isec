// Package tools pins every program isec downloads, so everyone gets the same findings.
// To upgrade one, change its version here. The digest after an image's version keeps a tag
// that is later moved to other content from being used; ./release.sh outdated prints both.
package tools

const (
	Gitleaks     = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
	Trivy        = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
	Grype        = "anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
	SonarScanner = "sonarsource/sonar-scanner-cli:12.5@sha256:8bb84373f00346f9a579adb7ccb2999f8cd050ab7167fa9ae08a16069de03c84"

	// Local data moves to a newer SonarQube by itself, but never back.
	SonarQube = "sonarqube:26.12.0.136340-community@sha256:823d10b1fb7b1524c9abd339f13caefbe52a5d1e26f5b3d436099b0aa7e941dc"
	// A new major version can't read the old data: everyone would need isec sonar purge.
	Postgres = "postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579"

	// Run with go run, so it needs no install and reuses the host's Go module auth.
	Govulncheck = "golang.org/x/vuln/cmd/govulncheck@v1.11.0"
)
