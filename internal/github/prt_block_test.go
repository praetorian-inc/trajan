package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/trajan/internal/engine"
	"github.com/praetorian-inc/trajan/internal/engine/detect"
	"github.com/praetorian-inc/trajan/pkg/finding"
)

// Timestamps and conclusions are from real GitHub API responses captured on
// 2026-12-08; a null conclusion is how GitHub reports a run that has not finished.
func runsPayload(runs ...string) string {
	return fmt.Sprintf(`{"total_count":%d,"workflow_runs":[%s]}`, len(runs), strings.Join(runs, ","))
}

func runJSON(conclusion, createdAt string) string {
	if conclusion == "" {
		return unfinishedRunJSON("queued", createdAt)
	}
	return fmt.Sprintf(`{"status":"completed","conclusion":%q,"created_at":%q}`, conclusion, createdAt)
}

func unfinishedRunJSON(status, createdAt string) string {
	return fmt.Sprintf(`{"status":%q,"conclusion":null,"created_at":%q}`, status, createdAt)
}

var (
	reactBlocked = runsPayload(
		runJSON("startup_failure", "2026-12-08T03:14:57Z"),
		runJSON("startup_failure", "2026-12-07T21:56:36Z"),
		runJSON("startup_failure", "2026-12-07T21:56:22Z"),
	)
	angularRunning = runsPayload(
		runJSON("success", "2026-12-08T05:03:01Z"),
		runJSON("success", "2026-12-08T05:02:48Z"),
		runJSON("success", "2026-12-08T00:41:54Z"),
	)
)

func parseRuns(t *testing.T, payload string) []prtRun {
	t.Helper()
	var list struct {
		WorkflowRuns []prtRun `json:"workflow_runs"`
	}
	if err := json.Unmarshal([]byte(payload), &list); err != nil {
		t.Fatal(err)
	}
	return list.WorkflowRuns
}

func TestPRTBlockEvidence(t *testing.T) {
	const prt, comment, review = "pull_request_target", "issue_comment", "pull_request_review"
	tests := []struct {
		name       string
		triggers   []string
		visibility string
		ghes       bool
		uncollect  bool
		nonDefault bool
		payload    string
		want       string
		contains   []string
		absent     []string
	}{
		{
			name: "no pull_request_target trigger", triggers: []string{comment}, visibility: "public", payload: reactBlocked,
			want:     prtNotApplicable,
			contains: []string{"no pull_request_target trigger", "issue_comment trigger on this workflow is not affected"},
		},
		{
			name: "copy on a non-default branch", triggers: []string{prt}, visibility: "public", payload: reactBlocked, nonDefault: true,
			want:     prtNotApplicable,
			contains: []string{"does not apply to this copy of the workflow", "runs the default branch's copy of a workflow file, not this branch's copy"},
			absent:   []string{"likely blocked", "live"},
		},
		{
			name: "GitHub Enterprise Server copy on a non-default branch gets the GHES reason", triggers: []string{prt}, visibility: "public", ghes: true, payload: reactBlocked, nonDefault: true,
			want:     prtNotApplicable,
			contains: []string{"GitHub Enterprise Server", "no such block"},
			absent:   []string{"does not apply to this copy of the workflow", "default branch's copy", "likely blocked", "live"},
		},
		{
			name: "private repo", triggers: []string{prt}, visibility: "private", payload: reactBlocked,
			want: prtNotApplicable, contains: []string{"the repo is private"},
		},
		{
			name: "internal repo", triggers: []string{prt}, visibility: "internal", payload: reactBlocked,
			want: prtNotApplicable, contains: []string{"the repo is internal"},
		},
		{
			name: "GitHub Enterprise Server has no block even with startup_failures", triggers: []string{prt}, visibility: "public", ghes: true, payload: reactBlocked,
			want:     prtNotApplicable,
			contains: []string{"GitHub Enterprise Server", "no such block"},
			absent:   []string{"likely blocked", "live"},
		},
		{
			name: "GitHub Enterprise Server with no history collected", triggers: []string{prt}, visibility: "public", ghes: true, uncollect: true,
			want: prtNotApplicable, contains: []string{"GitHub Enterprise Server"}, absent: []string{"not collected"},
		},
		{
			name: "history never collected", triggers: []string{prt}, visibility: "public", uncollect: true,
			want: prtHistoryUnknown, contains: []string{"not collected"}, absent: []string{"likely blocked"},
		},
		{
			name: "recent runs started (angular)", triggers: []string{prt}, visibility: "public", payload: angularRunning,
			want:     prtLive,
			contains: []string{"newest pull_request_target run started after", "trigger is live"},
		},
		{
			name: "newest run queued with null conclusion", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(runJSON("", "2026-12-08T06:00:00Z"), runJSON("startup_failure", "2026-12-07T21:56:36Z"), runJSON("startup_failure", "2026-12-07T21:56:22Z")),
			want:    prtHistoryUnknown, contains: []string{"inconclusive", "not established"}, absent: []string{"likely blocked", "live"},
		},
		{
			name: "newest run waiting", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(unfinishedRunJSON("waiting", "2026-12-08T06:00:00Z"), runJSON("success", "2026-12-07T21:56:36Z")),
			want:    prtHistoryUnknown, absent: []string{"live"},
		},
		{
			name: "newest run in progress with null conclusion", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(unfinishedRunJSON("in_progress", "2026-12-08T06:00:00Z"), runJSON("startup_failure", "2026-12-07T21:56:36Z"), runJSON("startup_failure", "2026-12-07T21:56:22Z")),
			want:    prtLive, contains: []string{"trigger is live"},
		},
		{
			name: "newest startup_failure over an older post-block success is not live", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(runJSON("startup_failure", "2026-12-08T03:14:57Z"), runJSON("success", "2026-12-05T10:00:00Z"), runJSON("startup_failure", "2026-12-03T10:00:00Z")),
			want:    prtHistoryUnknown, contains: []string{"inconclusive", "not established"}, absent: []string{"likely blocked", "live"},
		},
		{
			name: "three startup_failures since the block (react)", triggers: []string{prt}, visibility: "public", payload: reactBlocked,
			want:     prtLikelyBlocked,
			contains: []string{"3 newest", "likely blocked", "unless an Actions policy re-allows it"},
			absent:   []string{"live", "not affected"},
		},
		{
			name: "only an older success, no run since the block", triggers: []string{prt}, visibility: "public",
			payload:  runsPayload(runJSON("success", "2026-11-20T10:00:00Z")),
			want:     prtNotRunSinceBlock,
			contains: []string{"No pull_request_target run has happened since", "not confirmed"},
			absent:   []string{"live", "likely blocked"},
		},
		{
			name: "brownout failures before the block", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(runJSON("startup_failure", "2026-11-16T16:57:37Z"), runJSON("startup_failure", "2026-11-16T16:57:30Z"), runJSON("startup_failure", "2026-11-16T16:57:20Z")),
			want:    prtNotRunSinceBlock, absent: []string{"likely blocked"},
		},
		{
			name: "zero runs", triggers: []string{prt}, visibility: "public", payload: runsPayload(),
			want: prtNotRunSinceBlock, contains: []string{"No pull_request_target run has happened since"},
		},
		{
			name: "two post-block startup_failures, nothing started", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(runJSON("startup_failure", "2026-12-08T03:14:57Z"), runJSON("startup_failure", "2026-12-07T21:56:36Z")),
			want:    prtHistoryUnknown, contains: []string{"inconclusive", "not established"}, absent: []string{"likely blocked", "live"},
		},
		{
			name: "brownout failure is the oldest of the three", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(runJSON("startup_failure", "2026-12-08T03:14:57Z"), runJSON("startup_failure", "2026-12-07T21:56:36Z"), runJSON("startup_failure", "2026-11-16T16:57:37Z")),
			want:    prtHistoryUnknown, absent: []string{"likely blocked", "live"},
		},
		{
			name: "mixed triggers name the unaffected ones", triggers: []string{prt, comment, review}, visibility: "public", payload: reactBlocked,
			want:     prtLikelyBlocked,
			contains: []string{"issue_comment, pull_request_review triggers on this workflow are not affected"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var runs map[string][]prtRun
			if !tc.uncollect {
				runs = map[string][]prtRun{"ci.yml": parseRuns(t, tc.payload)}
			}
			in := newPRTBlockInput(tc.visibility, tc.ghes, runs, "ci.yml")
			in.nonDefaultBranch = tc.nonDefault
			status, sentence := prtBlockEvidence(tc.triggers, in)
			if status != tc.want {
				t.Errorf("status = %q, want %q (sentence: %s)", status, tc.want, sentence)
			}
			for _, s := range tc.contains {
				if !strings.Contains(sentence, s) {
					t.Errorf("sentence lacks %q: %s", s, sentence)
				}
			}
			for _, s := range tc.absent {
				if strings.Contains(sentence, s) {
					t.Errorf("sentence contains %q: %s", s, sentence)
				}
			}
		})
	}
}

// The sentence is hashed into the finding fingerprint, so two scans of the same
// status must produce byte-identical evidence whatever the run dates or counts.
func TestPRTRunEvidenceIsStablePerStatus(t *testing.T) {
	tests := []struct {
		name       string
		visibility string
		want       string
		a, b       string
	}{
		{"live", "public", prtLive, angularRunning, runsPayload(
			runJSON("success", "2026-12-20T09:00:00Z"),
			runJSON("startup_failure", "2026-12-19T09:00:00Z"),
			runJSON("startup_failure", "2026-12-18T09:00:00Z"),
		)},
		{"not_run_since_block", "public", prtNotRunSinceBlock, runsPayload(runJSON("success", "2026-11-20T10:00:00Z")), runsPayload(
			runJSON("startup_failure", "2026-11-16T16:57:37Z"),
			runJSON("startup_failure", "2026-11-16T16:57:30Z"),
			runJSON("startup_failure", "2026-11-16T16:57:20Z"),
		)},
		{"unknown", "public", prtHistoryUnknown, runsPayload(
			runJSON("startup_failure", "2026-12-08T03:14:57Z"),
			runJSON("startup_failure", "2026-12-07T21:56:36Z"),
		), runsPayload(
			runJSON("startup_failure", "2026-12-21T03:14:57Z"),
			runJSON("success", "2026-11-20T10:00:00Z"),
		)},
		{"not_applicable", "private", prtNotApplicable, reactBlocked, angularRunning},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, b := parseRuns(t, tc.a), parseRuns(t, tc.b)
			if a[0].CreatedAt.Equal(b[0].CreatedAt) {
				t.Fatalf("fixture pair does not vary the newest run date: %s", a[0].CreatedAt)
			}
			evidence := func(runs []prtRun) string {
				status, sentence := prtBlockEvidence([]string{"pull_request_target"},
					newPRTBlockInput(tc.visibility, false, map[string][]prtRun{"ci.yml": runs}, "ci.yml"))
				if status != tc.want {
					t.Fatalf("status = %q, want %q (sentence: %s)", status, tc.want, sentence)
				}
				return sentence
			}
			if ea, eb := evidence(a), evidence(b); ea != eb {
				t.Errorf("evidence differs between runs of the same status:\n a: %s\n b: %s", ea, eb)
			}
		})
	}
}

func writeRepoVisibility(t *testing.T, run, visibility string) {
	t.Helper()
	repoFile := map[string]any{"data": map[string]any{"repo": map[string]any{"visibility": visibility}}}
	if err := engine.WriteJSON(filepath.Join(run, engine.CollectRepo("r")), repoFile); err != nil {
		t.Fatal(err)
	}
}

func TestCollectPRTRunsThenLoadPRTRuns(t *testing.T) {
	tests := []struct {
		name       string
		visibility string
		baseURL    string
		workflow   string
		wantReqs   int
		wantFile   bool
		wantGHES   bool
		wantKey    string
	}{
		{"public repo is queried", "public", "", "ci.yml", 1, true, false, "ci.yml"},
		{"GHE.com data residency is queried", "public", "https://acme.ghe.com", "ci.yml", 1, true, false, "ci.yml"},
		{"private repo is never queried", "private", "", "ci.yml", 0, true, false, ""},
		{"unknown visibility is never queried", "", "", "ci.yml", 0, true, false, ""},
		// A GHES instance has no block, so it is recorded but never queried.
		{"GitHub Enterprise Server is recorded, not queried", "public", "https://ghes.example", "ci.yml", 0, true, true, ""},
		{"GitHub Enterprise Server is recorded even with no workflow", "public", "https://ghes.example", "", 0, true, true, ""},
		{"public repo with no workflow is never queried", "public", "", "", 0, true, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var reqs []*http.Request
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqs = append(reqs, r)
				w.Write([]byte(reactBlocked))
			}))
			defer srv.Close()

			run := t.TempDir()
			if tc.visibility != "" {
				writeRepoVisibility(t, run, tc.visibility)
			}

			var workflows []string
			if tc.workflow != "" {
				workflows = []string{tc.workflow}
			}
			err := collectPRTRuns(context.Background(), newTestClient(srv), engine.CurrentPhase{RunDir: run}, "o", "r", tc.baseURL, workflows)
			if err != nil {
				t.Fatalf("collectPRTRuns: %v", err)
			}

			if len(reqs) != tc.wantReqs {
				t.Fatalf("made %d requests, want %d", len(reqs), tc.wantReqs)
			}
			if tc.wantReqs == 1 {
				if got, want := reqs[0].URL.Path, "/repos/o/r/actions/workflows/"+tc.workflow+"/runs"; got != want {
					t.Errorf("path = %q, want %q", got, want)
				}
				if got := reqs[0].URL.Query().Get("event"); got != "pull_request_target" {
					t.Errorf("event = %q, want pull_request_target", got)
				}
			}
			_, statErr := os.Stat(filepath.Join(run, engine.CollectPRTRuns("r")))
			if tc.wantFile != (statErr == nil) {
				t.Errorf("prt-runs file present = %v, want %v (stat err %v)", statErr == nil, tc.wantFile, statErr)
			}

			got, ghes := loadPRTRuns(engine.PriorPhase{RunDir: run}, "r")
			if ghes != tc.wantGHES {
				t.Errorf("ghes = %v, want %v", ghes, tc.wantGHES)
			}
			if tc.wantKey == "" {
				if len(got) != 0 {
					t.Errorf("runs = %v, want no entries", got)
				}
				return
			}
			if want := map[string][]prtRun{tc.wantKey: parseRuns(t, reactBlocked)}; !reflect.DeepEqual(got, want) {
				t.Errorf("runs = %v, want %v", got, want)
			}
		})
	}
}

// pull_request_target runs the default branch's copy, so c.yml, which exists
// only on the selected dev branch, has no run history worth querying.
func TestCollectOneRepoQueriesPRTWorkflowsOfDefaultBranchOnly(t *testing.T) {
	workflowsOn := map[string]string{"": "a.yml b.yml", "dev": "b.yml c.yml"}
	var queried []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const workflows = "/repos/o/r/contents/.github/workflows"
		switch p := r.URL.Path; {
		case p == "/repos/o/r":
			w.Write([]byte(`{"default_branch":"main","visibility":"public"}`))
		case p == "/repos/o/r/branches":
			w.Write([]byte(`[{"name":"main"},{"name":"dev"}]`))
		case p == "/repos/o/r/rulesets":
			w.Write([]byte(`[{"id":1}]`))
		case p == "/repos/o/r/rulesets/1":
			w.Write([]byte(`{"id":1,"enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/dev"]}}}`))
		case p == workflows:
			var entries []string
			for _, name := range strings.Fields(workflowsOn[r.URL.Query().Get("ref")]) {
				entries = append(entries, fmt.Sprintf(`{"name":%q,"type":"file","sha":"s","size":1}`, name))
			}
			w.Write([]byte("[" + strings.Join(entries, ",") + "]"))
		case strings.HasPrefix(p, workflows+"/"):
			w.Write([]byte("on: pull_request_target\n"))
		case strings.HasSuffix(p, "/runs"):
			queried = append(queried, strings.TrimSuffix(strings.TrimPrefix(p, "/repos/o/r/actions/workflows/"), "/runs"))
			w.Write([]byte(runsPayload()))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cp := engine.CurrentPhase{RunDir: t.TempDir()}
	if _, err := collectOneRepo(context.Background(), &engine.Config{}, newTestClient(srv), cp,
		repoTarget{Owner: "o", Repo: "r"}, newTransitiveCache(), &engine.PhaseTimer{}); err != nil {
		t.Fatalf("collectOneRepo: %v", err)
	}
	if want := []string{"a.yml", "b.yml"}; !slices.Equal(queried, want) {
		t.Errorf("run history requested for %v, want %v", queried, want)
	}
}

// Real GitHub error bodies for a token that cannot read workflow runs and for a
// workflow that has no run history endpoint.
const (
	runsForbidden = `{"message":"Resource not accessible by personal access token","documentation_url":"https://docs.github.com/rest/actions/workflow-runs#list-workflow-runs-for-a-workflow","status":"403"}`
	runsNotFound  = `{"message":"Not Found","documentation_url":"https://docs.github.com/rest/actions/workflow-runs#list-workflow-runs-for-a-workflow","status":"404"}`
)

func TestCollectPRTRunsSoftFailures(t *testing.T) {
	type reply struct {
		status int
		body   string
	}
	tests := []struct {
		name     string
		replies  map[string]reply
		wantReqs []string
		want     map[string]string
	}{
		{
			name:     "403 on the first workflow stops the loop",
			replies:  map[string]reply{"a.yml": {403, runsForbidden}, "b.yml": {200, angularRunning}},
			wantReqs: []string{"a.yml"},
			want:     map[string]string{"a.yml": prtHistoryUnknown, "b.yml": prtHistoryUnknown},
		},
		{
			name:     "404 on one workflow does not stop the next",
			replies:  map[string]reply{"a.yml": {404, runsNotFound}, "b.yml": {200, angularRunning}},
			wantReqs: []string{"a.yml", "b.yml"},
			want:     map[string]string{"a.yml": prtHistoryUnknown, "b.yml": prtLive},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var reqs []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wf := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/o/r/actions/workflows/"), "/runs")
				reqs = append(reqs, wf)
				rep := tc.replies[wf]
				w.WriteHeader(rep.status)
				w.Write([]byte(rep.body))
			}))
			defer srv.Close()

			run := t.TempDir()
			writeRepoVisibility(t, run, "public")
			err := collectPRTRuns(context.Background(), newTestClient(srv), engine.CurrentPhase{RunDir: run}, "o", "r", "", []string{"a.yml", "b.yml"})
			if err != nil {
				t.Fatalf("collectPRTRuns: %v", err)
			}
			if !slices.Equal(reqs, tc.wantReqs) {
				t.Errorf("requested %v, want %v", reqs, tc.wantReqs)
			}

			runs, ghes := loadPRTRuns(engine.PriorPhase{RunDir: run}, "r")
			for wf, want := range tc.want {
				status, _ := prtBlockEvidence([]string{"pull_request_target"}, newPRTBlockInput("public", ghes, runs, wf))
				if status != want {
					t.Errorf("%s: status = %q, want %q", wf, status, want)
				}
			}
		})
	}
}

// normalizeJobs joins collect's repo visibility, prt-runs envelope and
// workflow files; only a run dir written by collect exercises that join.
func TestNormalizeJobsJoinsPRTRunsToWorkflowFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(reactBlocked))
	}))
	defer srv.Close()

	run := t.TempDir()
	writeRepoVisibility(t, run, "public")
	if err := collectPRTRuns(context.Background(), newTestClient(srv), engine.CurrentPhase{RunDir: run}, "o", "r", "", []string{"a.yml"}); err != nil {
		t.Fatalf("collectPRTRuns: %v", err)
	}
	for _, f := range []struct {
		branch    string
		isDefault bool
		name      string
	}{{"main", true, "a.yml"}, {"main", true, "b.yml"}, {"dev", false, "a.yml"}} {
		path := filepath.Join(run, engine.CollectWorkflowYAMLBranch("r", f.branch, f.isDefault, f.name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	jobs, err := normalizeJobs(context.Background(), engine.PriorPhase{RunDir: run}, engine.CurrentPhase{RunDir: run}, "o", &engine.PhaseTimer{})
	if err != nil {
		t.Fatalf("normalizeJobs: %v", err)
	}
	got := map[string]string{}
	for _, j := range jobs {
		got[j.Branch+"/"+j.WorkflowFilename] = j.PRTRunHistory
	}
	want := map[string]string{"main/a.yml": prtLikelyBlocked, "main/b.yml": prtHistoryUnknown, "dev/a.yml": prtNotApplicable}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("prt_run_history by branch/workflow = %v, want %v", got, want)
	}

	t.Run("legacy scan without instance metadata", func(t *testing.T) {
		if err := os.Remove(filepath.Join(run, engine.CollectPRTRuns("r"))); err != nil {
			t.Fatal(err)
		}
		jobs, err := normalizeJobs(context.Background(), engine.PriorPhase{RunDir: run}, engine.CurrentPhase{RunDir: run}, "o", &engine.PhaseTimer{})
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			if j.Branch == "dev" && j.WorkflowFilename == "a.yml" {
				if j.PRTRunHistory != prtHistoryUnknown || strings.Contains(j.PRTRunEvidence, "default branch's copy") {
					t.Errorf("unexpected legacy branch verdict: %s (%s)", j.PRTRunHistory, j.PRTRunEvidence)
				}
				return
			}
		}
		t.Fatal("missing dev/a.yml")
	})
}

func prtEndToEnd(t *testing.T, rule *detect.Rule, on string, runs []prtRun) (JobFact, map[string]any, finding.Finding) {
	t.Helper()
	const doc = `
on: %s
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install
`
	recs, err := normalizeWorkflowText(fmt.Sprintf(doc, on), normalizeCtx{
		org: "o", repo: "o/r", branch: "main", isDefault: true,
		relpath: "00-collect/workflows/o-r/ci.yml",
		prt:     newPRTBlockInput("public", false, map[string][]prtRun{"ci.yml": runs}, "ci.yml"),
	})
	if err != nil {
		t.Fatalf("normalizeWorkflowText: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 job, got %d", len(recs))
	}
	b, err := json.Marshal(recs[0])
	if err != nil {
		t.Fatal(err)
	}
	var job map[string]any
	if err := json.Unmarshal(b, &job); err != nil {
		t.Fatal(err)
	}
	matched := detect.EvaluateRule(rule, []map[string]any{job}, func(err error) {
		t.Errorf("unexpected eval error: %v", err)
	})
	if len(matched) != 1 {
		t.Fatalf("rule fired %d times, want 1 (run history must not suppress it)", len(matched))
	}
	return recs[0], job, detect.BuildFinding(provider, rule, matched[0], "job", "o", "")
}

func TestPRTRunEvidenceDoesNotSuppressFinding(t *testing.T) {
	tests := []struct {
		name         string
		on           string
		wantTriggers []string
		wantStatus   string
		wantEvidence []string
	}{
		{"pull_request_target only", "pull_request_target", []string{"pull_request_target"}, prtLikelyBlocked,
			[]string{"likely blocked"}},
		{"mixed triggers", "[pull_request_target, issue_comment]", []string{"pull_request_target", "issue_comment"}, prtLikelyBlocked,
			[]string{"likely blocked", "issue_comment trigger on this workflow is not affected"}},
	}

	rule := loadSpineRule(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, _, f := prtEndToEnd(t, rule, tc.on, parseRuns(t, reactBlocked))

			if got := slices.Sorted(slices.Values(rec.Triggers)); !slices.Equal(got, slices.Sorted(slices.Values(tc.wantTriggers))) {
				t.Errorf("triggers = %v, want %v", got, tc.wantTriggers)
			}
			if rec.PRTRunHistory != tc.wantStatus {
				t.Errorf("prt_run_history = %q, want %q", rec.PRTRunHistory, tc.wantStatus)
			}

			evidence := strings.Join(f.Evidence, "\n")
			for _, want := range append([]string{rec.PRTRunEvidence}, tc.wantEvidence...) {
				if !strings.Contains(evidence, want) {
					t.Errorf("evidence lacks %q: %q", want, f.Evidence)
				}
			}
		})
	}
}

func TestPRTRunDatesDoNotChangeFingerprint(t *testing.T) {
	rule := loadSpineRule(t)
	laterBlocked := parseRuns(t, runsPayload(
		runJSON("startup_failure", "2027-01-05T09:00:00Z"),
		runJSON("startup_failure", "2027-01-04T09:00:00Z"),
		runJSON("startup_failure", "2027-01-03T09:00:00Z"),
	))
	_, _, first := prtEndToEnd(t, rule, "pull_request_target", parseRuns(t, reactBlocked))
	_, _, rescan := prtEndToEnd(t, rule, "pull_request_target", laterBlocked)
	if first.Fingerprint == "" || first.Fingerprint != rescan.Fingerprint {
		t.Errorf("fingerprint changed across scans of the same status: %q -> %q", first.Fingerprint, rescan.Fingerprint)
	}

	_, _, live := prtEndToEnd(t, rule, "pull_request_target", parseRuns(t, angularRunning))
	if live.Fingerprint == first.Fingerprint {
		t.Errorf("fingerprint %q ignores the status, so the stability check above proves nothing", live.Fingerprint)
	}
}
