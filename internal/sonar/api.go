package sonar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Port matches compose.yaml: an uncommon one, since 9000 is often taken. Tests point it at
// a fake server.
var Port = "19731"

func URL() string { return "http://127.0.0.1:" + Port }

var client = &http.Client{Timeout: 30 * time.Second}

func do(req *http.Request, auth string, out any) error {
	if auth != "" {
		user, pass, _ := strings.Cut(auth, ":")
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 300)])))
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

func getJSON(ctx context.Context, auth, path string, q url.Values, out any) error {
	u := URL() + "/api/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	return do(req, auth, out)
}

func post(ctx context.Context, auth, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, URL()+"/api/"+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(req, auth, out)
}

// Get calls the API with the stored token.
func Get(ctx context.Context, path string, q url.Values, out any) error {
	tok, err := Token()
	if err != nil {
		return err
	}
	return getJSON(ctx, tok+":", path, q, out)
}
