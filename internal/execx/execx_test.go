package execx

import (
	"context"
	"strings"
	"testing"
)

func TestShell(t *testing.T) {
	var out strings.Builder
	if err := Shell(context.Background(), "cat; exit 0", strings.NewReader("hi"), &out, &out); err != nil || out.String() != "hi" {
		t.Errorf("%q %v", out.String(), err)
	}
	if Shell(context.Background(), "exit 3", nil, &out, &out) == nil {
		t.Error("exit 3: no error")
	}
}

func TestExec(t *testing.T) {
	ctx := context.Background()
	r, err := Exec(ctx, t.TempDir(), "sh", "-c", "echo out; echo err >&2; exit 3")
	if err != nil || r.Code != 3 || string(r.Stdout) != "out\n" || string(r.Stderr) != "err\n" {
		t.Fatalf("got %+v, %v", r, err)
	}
	if r, err := Exec(ctx, "", "true"); err != nil || r.Code != 0 {
		t.Fatalf("true: %+v, %v", r, err)
	}
	if _, err := Exec(ctx, "", "isec-no-such-binary"); err == nil {
		t.Fatal("missing binary: no error")
	}
}

func TestHave(t *testing.T) {
	if !Have("sh") || Have("isec-no-such-binary") {
		t.Fatal("Have is wrong")
	}
}

func TestTail(t *testing.T) {
	if got := Tail([]byte("a\nb\nc\n"), 2); got != "b | c" {
		t.Errorf("Tail = %q", got)
	}
	if got := Tail([]byte(" one "), 3); got != "one" {
		t.Errorf("Tail = %q", got)
	}
}

func TestWithEnv(t *testing.T) {
	t.Setenv("ISEC_KEPT", "kept")
	echo := func(ctx context.Context) string {
		res, err := Exec(ctx, "", "sh", "-c", "echo $ISEC_KEPT $ISEC_ADDED")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(res.Stdout))
	}
	if got := echo(WithEnv(context.Background(), "ISEC_ADDED=added")); got != "kept added" {
		t.Errorf("with: %q", got)
	}
	if got := echo(context.Background()); got != "kept" {
		t.Errorf("other commands see it: %q", got)
	}
}
