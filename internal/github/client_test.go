package github

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(srv *httptest.Server) *Client {
	c := NewClient("", "test-token", false)
	c.apiBase = srv.URL
	return c
}

func captureSleeps(c *Client) *[]float64 {
	var rec []float64
	c.sleepFn = func(_ context.Context, sec float64) { rec = append(rec, sec) }
	return &rec
}

func TestGet200Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "yes")
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	body, hdr, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("body = %q", body)
	}
	if hdr.Get("X-Custom") != "yes" {
		t.Fatalf("missing custom header: %v", hdr)
	}
}

func TestGet404AllowReturnsNilWithHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "h")
		w.WriteHeader(404)
		w.Write([]byte(`not found`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	body, hdr, err := c.Get(context.Background(), srv.URL+"/missing", nil, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if body != nil {
		t.Fatalf("expected nil body, got %q", body)
	}
	if hdr.Get("X-Custom") != "h" {
		t.Fatalf("expected headers returned on 404, got %v", hdr)
	}
}

func TestGet404NoAllowIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`nope`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	_, _, err := c.Get(context.Background(), srv.URL+"/missing", nil, false)
	var ghErr *GhError
	if !errors.As(err, &ghErr) {
		t.Fatalf("expected *GhError, got %v", err)
	}
	if ghErr.Status != 404 {
		t.Fatalf("status = %d", ghErr.Status)
	}
}

func TestGet502ThenRetried(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":1}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	body, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(body) != `{"ok":1}` {
		t.Fatalf("body = %q", body)
	}
	if atomic.LoadInt32(&n) != 2 {
		t.Fatalf("expected 2 attempts, got %d", n)
	}
	if len(*rec) != 1 || (*rec)[0] != 2 {
		t.Fatalf("expected one 2s sleep, got %v", *rec)
	}
}

func TestGet403RetryAfterSleepsCapped(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Header().Set("Retry-After", "300") // exceeds the 120 cap
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	if _, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(*rec) != 1 {
		t.Fatalf("expected exactly one sleep, got %v", *rec)
	}
	if (*rec)[0] != 120 {
		t.Fatalf("expected sleep capped at 120, got %v", (*rec)[0])
	}
}

func TestGet403RateLimitResetSleep(t *testing.T) {
	reset := time.Now().Unix() + 10
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	if _, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(*rec) != 1 {
		t.Fatalf("expected one sleep, got %v", *rec)
	}
	// reset-now ~10, +1 slack => ~11
	if (*rec)[0] <= 0 || (*rec)[0] > 120 {
		t.Fatalf("reset-path sleep out of range: %v", (*rec)[0])
	}
	if (*rec)[0] > 12 {
		t.Fatalf("reset-path sleep should be ~11s, got %v", (*rec)[0])
	}
}

// A primary limit answers 403 or 429, and the 429 carries no Retry-After of its
// own: the reset header is the whole instruction.
func TestGet429PrimaryLimitWaitsForReset(t *testing.T) {
	reset := time.Now().Unix() + 10
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
			w.WriteHeader(429)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":1}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	body, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	if err != nil {
		t.Fatalf("a 429 primary limit must be waited out, got %v", err)
	}
	if string(body) != `{"ok":1}` {
		t.Fatalf("body = %q", body)
	}
	if len(*rec) != 1 || (*rec)[0] <= 0 || (*rec)[0] > 12 {
		t.Fatalf("expected one ~11s reset wait, got %v", *rec)
	}
}

// A secondary limit can arrive with neither Retry-After nor a zeroed remaining
// count, and the documented answer is to wait a minute and back off from there.
func TestGetSecondaryLimitWithNoHeadersBacksOff(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Header().Set("X-RateLimit-Remaining", "4931")
		w.WriteHeader(403)
		w.Write([]byte(`{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	_, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	var ghErr *GhError
	if !errors.As(err, &ghErr) || ghErr.Status != 403 {
		t.Fatalf("expected a 403 *GhError after the retries ran out, got %v", err)
	}
	if len(*rec) == 0 || (*rec)[0] != 60 {
		t.Fatalf("first secondary-limit wait = %v, want 60s", *rec)
	}
	for i, d := range (*rec)[1:] {
		if d != 120 {
			t.Fatalf("wait %d = %v, want the 120s cap after the first minute (%v)", i+1, d, *rec)
		}
	}
	if atomic.LoadInt32(&n) != 6 {
		t.Fatalf("expected the 6-attempt loop to run out, got %d attempts", n)
	}
}

// A 403 that is a permission denial must not be slept for: it carries the same
// status as a rate limit and no wait will ever clear it.
func TestGetPermissionDenied403DoesNotWait(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Header().Set("X-RateLimit-Remaining", "4998")
		w.WriteHeader(403)
		w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	_, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	var ghErr *GhError
	if !errors.As(err, &ghErr) || ghErr.Status != 403 {
		t.Fatalf("expected an immediate 403 *GhError, got %v", err)
	}
	if len(*rec) != 0 {
		t.Fatalf("a permission 403 must not wait, slept %v", *rec)
	}
	if atomic.LoadInt32(&n) != 1 {
		t.Fatalf("expected a single attempt, got %d", n)
	}
}

func TestRateLimitWaitEndsWithTheContext(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(429)
		w.Write([]byte(`{"message":"You have exceeded a secondary rate limit."}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := c.Get(ctx, srv.URL+"/x", nil, false)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the 60s wait outlived the canceled context: took %v", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a context error once the wait was cut short, got %v", err)
	}
	if got := atomic.LoadInt32(&n); got > 2 {
		t.Fatalf("expected the loop to stop at the cancellation, got %d attempts", got)
	}
}

func TestGetSixAttemptExhaustion(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	c := newTestClient(srv)
	rec := captureSleeps(c)

	_, _, err := c.Get(context.Background(), srv.URL+"/x", nil, false)
	var ghErr *GhError
	if !errors.As(err, &ghErr) {
		t.Fatalf("expected *GhError after exhaustion, got %v", err)
	}
	// exhaustion surfaces the last status (503), not a synthetic 0
	if ghErr.Status != 503 {
		t.Fatalf("expected last-response status 503 after exhaustion, got %+v", ghErr)
	}
	if atomic.LoadInt32(&n) != 6 {
		t.Fatalf("expected 6 attempts, got %d", n)
	}
	if len(*rec) != 6 {
		t.Fatalf("expected 6 sleeps, got %v", *rec)
	}
}

func TestGetRawAlwaysErrorsOn404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`missing`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	_, _, err := c.GetRaw(context.Background(), srv.URL+"/x", nil, "application/vnd.github.raw")
	var ghErr *GhError
	if !errors.As(err, &ghErr) {
		t.Fatalf("expected *GhError on 404, got %v", err)
	}
	if ghErr.Status != 404 {
		t.Fatalf("status = %d", ghErr.Status)
	}
}

func TestGetRawAcceptOverride(t *testing.T) {
	var gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		w.WriteHeader(200)
		w.Write([]byte("raw-bytes"))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	body, _, err := c.GetRaw(context.Background(), srv.URL+"/x", nil, "application/vnd.github.raw")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(body) != "raw-bytes" {
		t.Fatalf("body = %q", body)
	}
	if gotAccept != "application/vnd.github.raw" {
		t.Fatalf("Accept override not applied, got %q", gotAccept)
	}
}

func TestPaginateFollowsLinkAcrossTwoPages(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/page1":
			if r.URL.Query().Get("per_page") == "" {
				t.Errorf("expected per_page on first request, got none")
			}
			w.Header().Set("Link", `<`+srv.URL+`/page2>; rel="next"`)
			w.WriteHeader(200)
			w.Write([]byte(`[{"id":1},{"id":2}]`))
		case "/page2":
			// the Link follow-up must not carry our params
			w.WriteHeader(200)
			w.Write([]byte(`[{"id":3}]`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c := newTestClient(srv)

	// drive paginateFrom directly so the first request can target the test server
	items, err := c.paginateFrom(context.Background(), srv.URL+"/page1", url.Values{}, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 items across 2 pages, got %d: %v", len(items), items)
	}
}

func TestPaginateItemsEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"total_count":2,"items":[{"id":1},{"id":2}]}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	items, err := c.paginateFrom(context.Background(), srv.URL+"/search", url.Values{}, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items from items envelope, got %d", len(items))
	}
}

func TestPaginateTotalCountEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"total_count":3,"repository_selection":"all","secrets":[{"name":"A"},{"name":"B"},{"name":"C"}]}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	items, err := c.paginateFrom(context.Background(), srv.URL+"/secrets", url.Values{}, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 items from total_count envelope, got %d", len(items))
	}
}

func TestPaginateBareArrayEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`[{"id":1},{"id":2},{"id":3},{"id":4}]`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	items, err := c.paginateFrom(context.Background(), srv.URL+"/repos", url.Values{}, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 items from bare array, got %d", len(items))
	}
}

func TestGetContentWithSHABase64(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		// base64("hello") = aGVsbG8=
		w.Write([]byte(`{"type":"file","encoding":"base64","content":"aGVsbG8=","sha":"deadbeef"}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	body, sha, ok, err := c.GetContentWithSHA(context.Background(), srv.URL+"/contents/x", "", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if string(body) != "hello" {
		t.Fatalf("body = %q", body)
	}
	if sha != "deadbeef" {
		t.Fatalf("sha = %q", sha)
	}
}

func TestGetContentWithSHASymlinkReturnsNotOk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"type":"symlink","sha":"abc"}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	body, sha, ok, err := c.GetContentWithSHA(context.Background(), srv.URL+"/contents/x", "", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok || body != nil || sha != "" {
		t.Fatalf("symlink should yield (nil,\"\",false), got (%q,%q,%v)", body, sha, ok)
	}
}

func TestGetContentWithSHARefThreadedAsParam(t *testing.T) {
	var gotRef string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRef = r.URL.Query().Get("ref")
		w.WriteHeader(200)
		w.Write([]byte(`{"type":"file","encoding":"base64","content":"eA==","sha":"s"}`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	if _, _, _, err := c.GetContentWithSHA(context.Background(), srv.URL+"/contents/x", "feature/foo", true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotRef != "feature/foo" {
		t.Fatalf("ref not threaded, got %q", gotRef)
	}
}

func TestResolveRefCommitSHA404ReturnsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`no commit`))
	}))
	defer srv.Close()
	c := newTestClient(srv)

	sha, err := c.ResolveRefCommitSHA(context.Background(), "o", "r", "deleted-branch")
	if err != nil {
		t.Fatalf("expected nil error on 404, got %v", err)
	}
	if sha != "" {
		t.Fatalf("expected empty sha, got %q", sha)
	}
}

func TestNextLink(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"", ""},
		{`<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`, "https://api.github.com/x?page=2"},
		{`<https://api.github.com/x?page=1>; rel="prev"`, ""},
	}
	for _, tc := range cases {
		if got := nextLink(tc.header); got != tc.want {
			t.Errorf("nextLink(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestQuoteKeepSlash(t *testing.T) {
	cases := []struct{ in, want string }{
		{"main", "main"},
		{"feature/foo", "feature/foo"},
		{"refs/heads/a b", "refs/heads/a%20b"},
		{"weird#?ref", "weird%23%3Fref"},
		{"a%b", "a%25b"},
	}
	for _, tc := range cases {
		if got := quoteKeepSlash(tc.in); got != tc.want {
			t.Errorf("quoteKeepSlash(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestInstanceEndpoints(t *testing.T) {
	cases := []struct {
		name                        string
		root                        string
		apiBase, graphQL, cloneBase string
	}{
		{"saas default", "", "https://api.github.com", "https://api.github.com/graphql", "https://github.com"},
		{"blank root is the saas default", "   ", "https://api.github.com", "https://api.github.com/graphql", "https://github.com"},
		{"enterprise server", "https://ghes.corp.example",
			"https://ghes.corp.example/api/v3", "https://ghes.corp.example/api/graphql", "https://ghes.corp.example"},
		{"trailing slash", "https://ghes.corp.example/",
			"https://ghes.corp.example/api/v3", "https://ghes.corp.example/api/graphql", "https://ghes.corp.example"},
		{"trailing slashes and spaces", "  https://ghes.corp.example//  ",
			"https://ghes.corp.example/api/v3", "https://ghes.corp.example/api/graphql", "https://ghes.corp.example"},
		{"subpath root", "https://corp.example/github",
			"https://corp.example/github/api/v3", "https://corp.example/github/api/graphql", "https://corp.example/github"},
		{"data residency", "https://acme.ghe.com",
			"https://api.acme.ghe.com", "https://api.acme.ghe.com/graphql", "https://acme.ghe.com"},
		{"data residency with a trailing slash", "https://acme.ghe.com/",
			"https://api.acme.ghe.com", "https://api.acme.ghe.com/graphql", "https://acme.ghe.com"},
		{"a host merely ending in the suffix text is enterprise server", "https://notghe.com",
			"https://notghe.com/api/v3", "https://notghe.com/api/graphql", "https://notghe.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, gql, clone := instanceEndpoints(tc.root)
			if api != tc.apiBase || gql != tc.graphQL || clone != tc.cloneBase {
				t.Errorf("instanceEndpoints(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tc.root, api, gql, clone, tc.apiBase, tc.graphQL, tc.cloneBase)
			}
			c := NewClient(tc.root, "t", false)
			if c.apiBase != tc.apiBase || c.graphQL != tc.graphQL || c.cloneBase != tc.cloneBase {
				t.Errorf("NewClient(%q) endpoints = (%q, %q, %q), want (%q, %q, %q)",
					tc.root, c.apiBase, c.graphQL, c.cloneBase, tc.apiBase, tc.graphQL, tc.cloneBase)
			}
			got, err := c.resolveURL("/orgs/acme")
			if err != nil || got != tc.apiBase+"/orgs/acme" {
				t.Errorf("resolveURL = (%q, %v), want %q", got, err, tc.apiBase+"/orgs/acme")
			}
		})
	}
}

func TestIsEnterpriseServer(t *testing.T) {
	cases := []struct {
		root string
		want bool
	}{
		{"", false},
		{"   ", false},
		{"https://acme.ghe.com", false},
		{"https://acme.ghe.com/", false},
		{"https://ghes.example", true},
		{"https://ghes.example/", true},
		{"https://corp.example/github", true},
		{"https://notghe.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.root, func(t *testing.T) {
			if got := isEnterpriseServer(tc.root); got != tc.want {
				t.Errorf("isEnterpriseServer(%q) = %v, want %v", tc.root, got, tc.want)
			}
		})
	}
}

func TestPaginateRefusesForeignNextLink(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("foreign host received an Authorization header")
		}
		w.Write([]byte(`[]`))
	}))
	defer foreign.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "<"+foreign.URL+`/p2>; rel="next"`)
		w.Write([]byte(`[{"id":1}]`))
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if _, err := c.Paginate(context.Background(), "/orgs/acme/repos", nil, 100); err == nil {
		t.Fatal("Paginate followed the foreign next link")
	}
	if n := foreignHits.Load(); n != 0 {
		t.Fatalf("foreign host was requested %d times", n)
	}
}

func TestResolveURLPinsSchemeAndHost(t *testing.T) {
	c := NewClient("https://ghes.example", "test-token", false)
	cases := []struct {
		in   string
		want bool
	}{
		{"/orgs/acme", true},
		{"https://ghes.example/api/v3/orgs/acme/repos?page=2", true},
		{"http://ghes.example/api/v3/orgs/acme/repos?page=2", false},
		{"https://ghes.example.attacker.test/api/v3/x", false},
	}
	for _, tc := range cases {
		_, err := c.resolveURL(tc.in)
		if (err == nil) != tc.want {
			t.Errorf("resolveURL(%q) err = %v, want allowed=%v", tc.in, err, tc.want)
		}
	}
}

func TestGetRefusesCrossHostRedirect(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("foreign host received an Authorization header")
		}
		w.Write([]byte(`{}`))
	}))
	defer foreign.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL+"/landed", http.StatusFound)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if _, _, err := c.Get(context.Background(), "/orgs/acme", nil, false); err == nil {
		t.Fatal("Get followed the cross-host redirect")
	}
	if n := foreignHits.Load(); n != 0 {
		t.Fatalf("foreign host was requested %d times", n)
	}
}
