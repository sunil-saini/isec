package runners

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const sonarProperties = "sonar-project.properties"

// sonarFilters are the two settings isec takes from the repo's sonar-project.properties: which
// files the project wants checked.
type sonarFilters struct{ only, skip []string }

var (
	propertyComment = regexp.MustCompile(`(?m)^[ \t]*[#!].*$`)
	continuedLine   = regexp.MustCompile(`\\\r?\n[ \t]*`)
	filterProperty  = regexp.MustCompile(`(?m)^[ \t]*sonar\.(inclusions|exclusions)[ \t]*[=:](.*)$`)
)

func readSonarFilters(root string) (sonarFilters, error) {
	b, err := os.ReadFile(filepath.Join(root, sonarProperties))
	if os.IsNotExist(err) {
		return sonarFilters{}, nil
	}
	if err != nil {
		return sonarFilters{}, err
	}
	text := continuedLine.ReplaceAllString(propertyComment.ReplaceAllString(string(b), ""), "")
	var f sonarFilters
	for _, m := range filterProperty.FindAllStringSubmatch(text, -1) {
		if m[1] == "inclusions" {
			f.only = patterns(m[2])
		} else {
			f.skip = patterns(m[2])
		}
	}
	return f, nil
}

func patterns(list string) []string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// note tells what was left out, so a clean result isn't read as covering everything.
func (f sonarFilters) note() string {
	var parts []string
	if len(f.only) > 0 {
		parts = append(parts, "checks only "+strings.Join(f.only, ", "))
	}
	if len(f.skip) > 0 {
		parts = append(parts, "leaves out "+strings.Join(f.skip, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return sonarProperties + " " + strings.Join(parts, " and ")
}
