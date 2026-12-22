package runners

import "testing"

func TestParseGovulncheck(t *testing.T) {
	stream := `{"osv":{"id":"GO-2026-1","summary":"bad parse","aliases":["CVE-2026-9"]}}
{"finding":{"osv":"GO-2026-1","fixed_version":"v0.2.0","trace":[{"module":"golang.org/x/net","version":"v0.1.0","package":"golang.org/x/net/html","function":"Parse"}]}}
{"finding":{"osv":"GO-2026-1","fixed_version":"v0.2.0","trace":[{"module":"golang.org/x/net","version":"v0.1.0","package":"golang.org/x/net/html","function":"Parse"},{"function":"main"}]}}
{"osv":{"id":"GO-2026-2","summary":"unused"}}
{"finding":{"osv":"GO-2026-2","trace":[{"module":"example.com/m","version":"v1.0.0"}]}}
`
	fs, err := parseGovulncheck([]byte(stream), ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want only the called one: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Rule != "GO-2026-1" || f.Fixed != "v0.2.0" || f.Package != "golang.org/x/net" || f.Message != "bad parse CVE-2026-9" {
		t.Errorf("finding = %+v", f)
	}
}
