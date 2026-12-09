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
)

// Timestamps and conclusions are from real GitHub API responses captured on
// 2026-12-08; a null conclusion is how GitHub reports a run still in flight.
func runsPayload(runs ...string) string {
	return fmt.Sprintf(`{"total_count":%d,"workflow_runs":[%s]}`, len(runs), strings.Join(runs, ","))
}

func runJSON(conclusion, createdAt string) string {
	status, concl := "completed", `"`+conclusion+`"`
	if conclusion == "" {
		status, concl = "queued", "null"
	}
	return fmt.Sprintf(`{"status":%q,"conclusion":%s,"created_at":%q}`, status, concl, createdAt)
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

func TestPRTRunsBlocked(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    bool
	}{
		{"three post-enforcement startup_failures (react)", reactBlocked, true},
		{"workflow still running (angular)", angularRunning, false},
		{
			"brownout failure is the oldest of the three",
			runsPayload(
				runJSON("startup_failure", "2026-12-08T03:14:57Z"),
				runJSON("startup_failure", "2026-12-07T21:56:36Z"),
				runJSON("startup_failure", "2026-11-16T16:57:37Z"),
			),
			false,
		},
		{
			"newest run still queued",
			runsPayload(
				runJSON("", "2026-12-08T06:00:00Z"),
				runJSON("startup_failure", "2026-12-07T21:56:36Z"),
				runJSON("startup_failure", "2026-12-07T21:56:22Z"),
			),
			false,
		},
		{
			"only two runs",
			runsPayload(
				runJSON("startup_failure", "2026-12-08T03:14:57Z"),
				runJSON("startup_failure", "2026-12-07T21:56:36Z"),
			),
			false,
		},
		{"no runs", runsPayload(), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := prtRunsBlocked(parseRuns(t, tc.payload)); got != tc.want {
				t.Errorf("prtRunsBlocked = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPRTBlockEvidence(t *testing.T) {
	const prt, comment, review = "pull_request_target", "issue_comment", "pull_request_review"
	tests := []struct {
		name       string
		triggers   []string
		visibility string
		uncollect  bool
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
			name: "private repo", triggers: []string{prt}, visibility: "private", payload: reactBlocked,
			want: prtNotApplicable, contains: []string{"the repo is private"},
		},
		{
			name: "internal repo", triggers: []string{prt}, visibility: "internal", payload: reactBlocked,
			want: prtNotApplicable, contains: []string{"the repo is internal"},
		},
		{
			name: "history never collected", triggers: []string{prt}, visibility: "public", uncollect: true,
			want: prtHistoryUnknown, contains: []string{"not collected"}, absent: []string{"likely blocked"},
		},
		{
			name: "recent runs started (angular)", triggers: []string{prt}, visibility: "public", payload: angularRunning,
			want:     prtLive,
			contains: []string{"Of the newest 3", "0 failed to start", "started on 2026-12-08", "trigger is live"},
		},
		{
			name: "newest run queued with null conclusion", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(
				runJSON("", "2026-12-08T06:00:00Z"),
				runJSON("startup_failure", "2026-12-07T21:56:36Z"),
				runJSON("startup_failure", "2026-12-07T21:56:22Z"),
			),
			want: prtLive, contains: []string{"2 failed to start", "started on 2026-12-08"},
		},
		{
			name: "a run after the block started behind a newer failure", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(
				runJSON("startup_failure", "2026-12-08T03:14:57Z"),
				runJSON("success", "2026-12-05T10:00:00Z"),
				runJSON("startup_failure", "2026-12-03T10:00:00Z"),
			),
			want: prtLive, contains: []string{"started on 2026-12-05"},
		},
		{
			name: "three startup_failures since the block (react)", triggers: []string{prt}, visibility: "public", payload: reactBlocked,
			want:     prtLikelyBlocked,
			contains: []string{"3 failed to start", "newest run was on 2026-12-08", "likely blocked", "unless an Actions policy re-allows it"},
			absent:   []string{"live", "not affected"},
		},
		{
			name: "only an older success, no run since the block", triggers: []string{prt}, visibility: "public",
			payload:  runsPayload(runJSON("success", "2026-11-20T10:00:00Z")),
			want:     prtNotRunSinceBlock,
			contains: []string{"newest run was on 2026-11-20", "No run since", "not confirmed"},
			absent:   []string{"live", "likely blocked"},
		},
		{
			name: "brownout failures before the block", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(
				runJSON("startup_failure", "2026-11-16T16:57:37Z"),
				runJSON("startup_failure", "2026-11-16T16:57:30Z"),
				runJSON("startup_failure", "2026-11-16T16:57:20Z"),
			),
			want: prtNotRunSinceBlock, absent: []string{"likely blocked"},
		},
		{
			name: "zero runs", triggers: []string{prt}, visibility: "public", payload: runsPayload(),
			want: prtNotRunSinceBlock, contains: []string{"No pull_request_target runs were found", "No run since"},
		},
		{
			name: "two post-block startup_failures, nothing started", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(
				runJSON("startup_failure", "2026-12-08T03:14:57Z"),
				runJSON("startup_failure", "2026-12-07T21:56:36Z"),
			),
			want:     prtHistoryUnknown,
			contains: []string{"2 failed to start", "Fewer than 3 runs", "not established"},
			absent:   []string{"likely blocked", "live"},
		},
		{
			name: "post-block failure over an older success", triggers: []string{prt}, visibility: "public",
			payload: runsPayload(
				runJSON("startup_failure", "2026-12-08T03:14:57Z"),
				runJSON("success", "2026-11-20T10:00:00Z"),
			),
			want: prtHistoryUnknown, absent: []string{"likely blocked", "live"},
		},
		{
			name: "mixed triggers name the unaffected ones", triggers: []string{prt, comment, review}, visibility: "public", payload: reactBlocked,
			want:     prtLikelyBlocked,
			contains: []string{"issue_comment, pull_request_review triggers on this workflow are not affected"},
		},
		{
			name: "pull_request_target alone has no unaffected clause", triggers: []string{prt}, visibility: "public", payload: reactBlocked,
			want: prtLikelyBlocked, absent: []string{"not affected"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var runs map[string][]prtRun
			if !tc.uncollect {
				runs = map[string][]prtRun{"ci.yml": parseRuns(t, tc.payload)}
			}
			status, sentence := prtBlockEvidence(tc.triggers, newPRTBlockInput(tc.visibility, runs, "ci.yml"))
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

func TestCollectPRTRunsThenLoadPRTRuns(t *testing.T) {
	tests := []struct {
		name       string
		visibility string
		workflow   string
		wantReqs   int
		wantKey    string
	}{
		{"public repo is queried", "public", "ci.yml", 1, "ci.yml"},
		{"private repo is never queried", "private", "ci.yml", 0, ""},
		{"unknown visibility is never queried", "", "ci.yml", 0, ""},
		// Workflow files are stored under GHKey(name), so the history must be keyed
		// the same way for normalize's per-file lookup to find it.
		{"key matches how workflow files are stored", "public", "release candidate.yml", 1, engine.GHKey("release candidate.yml")},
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
				repoFile := map[string]any{"data": map[string]any{"repo": map[string]any{"visibility": tc.visibility}}}
				if err := engine.WriteJSON(filepath.Join(run, engine.CollectRepo("r")), repoFile); err != nil {
					t.Fatal(err)
				}
			}

			err := collectPRTRuns(context.Background(), newTestClient(srv), engine.CurrentPhase{RunDir: run}, "o", "r", []string{tc.workflow})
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
			} else if _, err := os.Stat(filepath.Join(run, engine.CollectPRTRuns("r"))); !os.IsNotExist(err) {
				t.Errorf("prt-runs file written for a repo that was not queried (stat err %v)", err)
			}

			got := loadPRTRuns(engine.PriorPhase{RunDir: run}, "r")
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

func TestPRTRunEvidenceDoesNotSuppressFinding(t *testing.T) {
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
			runs := map[string][]prtRun{"ci.yml": parseRuns(t, reactBlocked)}
			recs, err := normalizeWorkflowText(fmt.Sprintf(doc, tc.on), normalizeCtx{
				org: "o", repo: "o/r", branch: "main", isDefault: true,
				relpath: "00-collect/workflows/o-r/ci.yml",
				prt:     newPRTBlockInput("public", runs, "ci.yml"),
			})
			if err != nil {
				t.Fatalf("normalizeWorkflowText: %v", err)
			}
			if len(recs) != 1 {
				t.Fatalf("want 1 job, got %d", len(recs))
			}

			if got := slices.Sorted(slices.Values(recs[0].Triggers)); !slices.Equal(got, slices.Sorted(slices.Values(tc.wantTriggers))) {
				t.Errorf("triggers = %v, want %v", got, tc.wantTriggers)
			}
			if recs[0].PRTRunHistory != tc.wantStatus {
				t.Errorf("prt_run_history = %q, want %q", recs[0].PRTRunHistory, tc.wantStatus)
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
			f := detect.BuildFinding(provider, rule, matched[0], "job", "o", "")
			evidence := strings.Join(f.Evidence, "\n")
			for _, want := range append([]string{recs[0].PRTRunEvidence}, tc.wantEvidence...) {
				if !strings.Contains(evidence, want) {
					t.Errorf("evidence lacks %q: %q", want, f.Evidence)
				}
			}
		})
	}
}
