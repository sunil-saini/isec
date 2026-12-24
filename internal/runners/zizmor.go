package runners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/tools"
)

// Zizmor checks GitHub Actions workflows, which Trivy doesn't read.
var Zizmor = Runner{
	Name: "zizmor",
	Skip: func(e *Env) string {
		if len(e.Repo.Workflows) == 0 {
			return "no GitHub Actions workflow"
		}
		return needDocker(e)
	},
	Run: runZizmor,
}

type zizmorFinding struct {
	Ident, Desc    string
	Determinations struct{ Severity string }
	Locations      []zizmorLocation
}

type zizmorLocation struct {
	Symbolic struct {
		Kind, Annotation string
		Key              struct {
			Local struct {
				Path string `json:"verbatim_path"`
			}
		}
		FeatureKind json.RawMessage `json:"feature_kind"` // a string or an object
	}
	Concrete struct {
		Location struct {
			Start struct{ Row int } `json:"start_point"`
		}
	}
}

func runZizmor(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
	// Without strict collection a file it can't read is only a warning, and the scan looks clean
	args := []string{"--offline", "--quiet", "--strict-collection", "--no-exit-codes", "--format", "json-v1",
		"--min-severity", "medium", "--min-confidence", "medium"}
	for _, f := range e.Repo.Workflows {
		args = append(args, "./"+f) // a name can start with a dash
	}
	res, err := container(ctx, e, tools.Zizmor, "zizmor", nil, args...)
	if err != nil {
		return nil, "", err
	}
	if res.Code != 0 {
		return nil, "", zizmorError(res.Stderr)
	}
	var found []zizmorFinding
	if err := json.Unmarshal(res.Stdout, &found); err != nil {
		return nil, "", fmt.Errorf("zizmor report: %w", err)
	}
	var fs []findings.Finding
	for _, f := range found {
		fs = append(fs, f.finding())
	}
	return fs, "", nil
}

var unreadable = regexp.MustCompile(`failed to load file://(?:\./)?(.+) as `)

func zizmorError(stderr []byte) error {
	if m := unreadable.FindSubmatch(stderr); m != nil {
		return fmt.Errorf("can't read %s: %s", m[1], strings.TrimLeft(execx.Tail(stderr, 1), " 0123456789:"))
	}
	return errors.New("zizmor: " + execx.Tail(stderr, 3))
}

func (f zizmorFinding) finding() findings.Finding {
	out := findings.Finding{Tool: "zizmor", Category: findings.Misconfig, Severity: findings.ParseSeverity(f.Determinations.Severity),
		Rule: f.Ident, Message: f.Desc}
	if f.Ident == "unpinned-uses" {
		out.Severity = findings.Medium // zizmor says high, but nearly every workflow has some, so it shouldn't block
	}
	for _, l := range f.Locations {
		if l.Symbolic.Kind != "Primary" {
			continue
		}
		out.File, out.Line = strings.TrimPrefix(l.Symbolic.Key.Local.Path, "./"), l.Concrete.Location.Start.Row+1
		if expr := l.expression(); expr != "" {
			out.Message = expr + " " + l.Symbolic.Annotation + " (" + f.Desc + ")"
			if outsiderText.MatchString(expr) {
				out.Severity = findings.Critical
			}
		} else {
			out.Message += ": " + l.Symbolic.Annotation
		}
		break
	}
	return out
}

// outsiderText is what anyone who can comment or open a pull request writes freely.
var outsiderText = regexp.MustCompile(`^github\.(head_ref|event\.(comment|review|issue|pull_request|discussion)\.(body|title|head\.(ref|label)))$`)

// expression is the value a template injection pastes into a script.
func (l zizmorLocation) expression() string {
	var kind struct {
		Subfeature struct{ Fragment struct{ Raw string } }
	}
	_ = json.Unmarshal(l.Symbolic.FeatureKind, &kind) // a plain string when there is no expression
	return kind.Subfeature.Fragment.Raw
}
