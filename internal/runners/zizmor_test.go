package runners

import (
	"context"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/tools"
)

const zizmorReport = `[
{"ident":"template-injection","desc":"code injection","determinations":{"severity":"High"},"locations":[
  {"symbolic":{"kind":"Hidden","annotation":"this step","feature_kind":"Normal","key":{"Local":{"verbatim_path":"./.github/workflows/ci.yml"}}},"concrete":{"location":{"start_point":{"row":9}}}},
  {"symbolic":{"kind":"Primary","annotation":"may expand into code","feature_kind":{"Subfeature":{"after":1,"fragment":{"Raw":"github.event.comment.body"}}},"key":{"Local":{"verbatim_path":"./.github/workflows/ci.yml"}}},"concrete":{"location":{"start_point":{"row":11}}}}]},
{"ident":"unpinned-uses","desc":"unpinned action","determinations":{"severity":"High"},"locations":[
  {"symbolic":{"kind":"Primary","annotation":"not pinned","feature_kind":"Normal","key":{"Local":{"verbatim_path":"./act/action.yml"}}},"concrete":{"location":{"start_point":{"row":0}}}}]}
]`

func TestZizmor(t *testing.T) {
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() != tools.Zizmor {
			return ok()
		}
		if !c.has("--offline") || !c.has("--strict-collection") || !c.has("./.github/workflows/ci.yml") {
			t.Errorf("args = %v", c.args)
		}
		return execx.Result{Stdout: []byte(zizmorReport)}, nil
	})
	fs, _, err := Zizmor.Run(context.Background(), newEnv(t, true))
	if err != nil || len(fs) != 2 {
		t.Fatalf("%+v %v", fs, err)
	}
	if f := fs[0]; f.Location() != ".github/workflows/ci.yml:12" || f.Severity != findings.Critical || f.Message != "github.event.comment.body may expand into code (code injection)" {
		t.Errorf("injection = %+v", f)
	}
	if f := fs[1]; f.Location() != "act/action.yml:1" || f.Severity != findings.Medium || f.Message != "unpinned action: not pinned" {
		t.Errorf("unpinned = %+v", f)
	}
	for expr, want := range map[string]bool{"github.head_ref": true, "github.event.pull_request.head.ref": true, "github.event.issue.number": false, "inputs.repo": false} {
		if outsiderText.MatchString(expr) != want {
			t.Errorf("%s: outsider text = %v", expr, !want)
		}
	}
	failsCleanly(t, tools.Zizmor, Zizmor.Run)
}

func TestZizmorNamesUnreadableFile(t *testing.T) {
	err := zizmorError([]byte("fatal: no audit was performed\nfailed to load file://./.github/workflows/ci.yml as workflow\n\nCaused by:\n    0: invalid YAML syntax\n    1: did not find expected node\n"))
	if err.Error() != "can't read .github/workflows/ci.yml: did not find expected node" {
		t.Error(err)
	}
	if err := zizmorError([]byte("panic")); !strings.Contains(err.Error(), "zizmor: panic") {
		t.Error(err)
	}
}
