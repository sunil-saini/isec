package runners

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/sonar"
)

func relPath(component string) string {
	_, p, _ := strings.Cut(component, ":")
	return p
}

type sonarIssue struct {
	Rule, Severity, Component, Message string
	Line                               int
	Impacts                            []struct{ Severity string }
}

// severity: newer servers leave the legacy severity empty and rate impacts instead.
func (i sonarIssue) severity() findings.Severity {
	if i.Severity == "" && len(i.Impacts) > 0 {
		return findings.ParseSeverity(i.Impacts[0].Severity)
	}
	return findings.ParseSeverity(i.Severity)
}

// eachPage reads a SonarQube list to its end. SonarQube serves no more than 10,000 entries,
// and a list cut short must not pass as complete.
func eachPage(what string, read func(page url.Values) (total int, err error)) error {
	const pageSize, maxPages = 500, 20
	for page := 1; ; page++ {
		total, err := read(url.Values{"ps": {strconv.Itoa(pageSize)}, "p": {strconv.Itoa(page)}})
		switch {
		case err != nil:
			return err
		case page*pageSize >= total:
			return nil
		case page == maxPages:
			return fmt.Errorf("only the first %d of %d %s could be read", maxPages*pageSize, total, what)
		}
	}
}

func sonarIssues(ctx context.Context, key string) ([]findings.Finding, error) {
	var out []findings.Finding
	err := eachPage("issues", func(q url.Values) (int, error) {
		var r struct {
			Total  int
			Issues []sonarIssue
		}
		q.Set("components", key)
		q.Set("resolved", "false")
		err := sonar.Get(ctx, "issues/search", q, &r)
		for _, i := range r.Issues {
			out = append(out, findings.Finding{
				Tool: "sonar", Category: findings.Code, Severity: i.severity(),
				Rule: i.Rule, Message: i.Message, File: relPath(i.Component), Line: i.Line,
			})
		}
		return r.Total, err
	})
	return out, err
}

func sonarHotspots(ctx context.Context, key string) ([]findings.Finding, error) {
	var out []findings.Finding
	err := eachPage("hotspots", func(q url.Values) (int, error) {
		var r struct {
			Paging   struct{ Total int }
			Hotspots []struct {
				Component, Message, RuleKey, VulnerabilityProbability string
				Line                                                  int
			}
		}
		q.Set("project", key)
		q.Set("status", "TO_REVIEW")
		err := sonar.Get(ctx, "hotspots/search", q, &r)
		for _, h := range r.Hotspots {
			out = append(out, findings.Finding{
				Tool: "sonar", Category: findings.Hotspot, Severity: findings.ParseSeverity(h.VulnerabilityProbability),
				Rule: h.RuleKey, Message: "hotspot: " + h.Message, File: relPath(h.Component), Line: h.Line,
			})
		}
		return r.Paging.Total, err
	})
	return out, err
}

func sonarSummary(ctx context.Context, e *Env, key string) string {
	var g struct{ ProjectStatus struct{ Status string } }
	_ = sonar.Get(ctx, "qualitygates/project_status", url.Values{"projectKey": {key}}, &g)
	var m struct {
		Component struct {
			Measures []struct{ Metric, Value string }
		}
	}
	_ = sonar.Get(ctx, "measures/component", url.Values{"component": {key}, "metricKeys": {"coverage"}}, &m)
	cov := "n/a"
	for _, x := range m.Component.Measures {
		cov = x.Value + "%"
	}
	return fmt.Sprintf("gate %s · coverage %s · %s/dashboard?id=%s", g.ProjectStatus.Status, coverageLabel(e, cov), sonar.URL(), url.QueryEscape(key))
}

func coverageLabel(e *Env, cov string) string {
	switch {
	case !e.Repo.Has(repo.Go):
		return "not measured (only Go tests are run)"
	case e.NoTests:
		return "not measured (tests not run)"
	case e.Full:
		return cov
	}
	if c, _ := reportPaths(e); c == "" {
		return "not measured (no Go package changed)"
	}
	return cov + " (changed packages only)"
}
