package github

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/praetorian-inc/trajan/internal/engine"
)

// GitHub began blocking pull_request_target by default on 2026-12-02. A
// startup_failure before that (the November brownouts) says nothing about it.
var prtDefaultBlockStart = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

const (
	prtNotApplicable    = "not_applicable"
	prtLive             = "live"
	prtLikelyBlocked    = "likely_blocked"
	prtNotRunSinceBlock = "not_run_since_block"
	prtHistoryUnknown   = "unknown"
	prtBlockDateLayout  = "2006-01-02"
	prtBlockName        = "GitHub's pull_request_target default block (public repos, from 2026-12-02)"
	prtPolicyOverride   = "unless an Actions policy re-allows it"
)

var prtUnaffectedTriggers = []string{"issue_comment", "pull_request_review", "pull_request_review_comment"}

type prtRun struct {
	Conclusion string    `json:"conclusion"`
	CreatedAt  time.Time `json:"created_at"`
}

// collected tells a workflow with no runs apart from one whose history was
// never collected or could not be read.
type prtBlockInput struct {
	visibility string
	runs       []prtRun
	collected  bool
}

// A blocked run never starts, so its conclusion is startup_failure. Three in a
// row, newest first, separate a blocked workflow from a one-off failure.
func prtRunsBlocked(runs []prtRun) bool {
	if len(runs) < 3 {
		return false
	}
	for _, r := range runs[:3] {
		if !prtRunFailedToStart(r) || r.CreatedAt.Before(prtDefaultBlockStart) {
			return false
		}
	}
	return true
}

func prtRunFailedToStart(r prtRun) bool { return r.Conclusion == "startup_failure" }

// Evidence only: the result never changes what a workflow is triggered by. A
// run with a null conclusion (queued) was scheduled, so it counts as started.
func prtBlockEvidence(triggers []string, in prtBlockInput) (status, sentence string) {
	var conclusion string
	switch {
	case !slices.Contains(triggers, "pull_request_target"):
		status = prtNotApplicable
		conclusion = prtBlockName + " does not apply to this workflow: it has no pull_request_target trigger."
	case in.visibility != "" && in.visibility != "public":
		status = prtNotApplicable
		conclusion = fmt.Sprintf("%s does not apply: the repo is %s.", prtBlockName, in.visibility)
	case !in.collected:
		status = prtHistoryUnknown
		conclusion = "pull_request_target run history was not collected or could not be read for this workflow, so whether " + prtBlockName + " applies is not established."
	default:
		status, conclusion = prtRunsVerdict(in.runs)
	}
	if unaffected := unaffectedTriggers(triggers); len(unaffected) > 0 {
		verb, noun := "is", "trigger"
		if len(unaffected) > 1 {
			verb, noun = "are", "triggers"
		}
		conclusion += fmt.Sprintf(" The %s %s on this workflow %s not affected by the block.", strings.Join(unaffected, ", "), noun, verb)
	}
	return status, conclusion
}

func prtRunsVerdict(runs []prtRun) (status, sentence string) {
	failed := 0
	for _, r := range runs {
		if prtRunFailedToStart(r) {
			failed++
		}
	}
	facts := "No pull_request_target runs were found."
	if len(runs) > 0 {
		facts = fmt.Sprintf("Of the newest %d pull_request_target runs, %d failed to start (startup_failure); the newest run was on %s.",
			len(runs), failed, runs[0].CreatedAt.UTC().Format(prtBlockDateLayout))
	}

	if i := slices.IndexFunc(runs, func(r prtRun) bool {
		return !prtRunFailedToStart(r) && !r.CreatedAt.Before(prtDefaultBlockStart)
	}); i >= 0 {
		return prtLive, fmt.Sprintf("%s A run started on %s, after GitHub's default block began on 2026-12-02, so the pull_request_target trigger is live.",
			facts, runs[i].CreatedAt.UTC().Format(prtBlockDateLayout))
	}
	if prtRunsBlocked(runs) {
		return prtLikelyBlocked, fmt.Sprintf("%s All of them are after GitHub's default block began on 2026-12-02, so the pull_request_target trigger is likely blocked %s.",
			facts, prtPolicyOverride)
	}
	if !slices.ContainsFunc(runs, func(r prtRun) bool { return !r.CreatedAt.Before(prtDefaultBlockStart) }) {
		return prtNotRunSinceBlock, fmt.Sprintf("%s No run since GitHub's default block began on 2026-12-02. GitHub blocks pull_request_target by default on public repos %s; this is not confirmed.",
			facts, prtPolicyOverride)
	}
	return prtHistoryUnknown, fmt.Sprintf("%s Fewer than 3 runs since GitHub's default block began on 2026-12-02 are available and none of them started, so whether the block applies is not established.", facts)
}

func unaffectedTriggers(triggers []string) []string {
	return slices.DeleteFunc(slices.Clone(triggers), func(t string) bool { return !slices.Contains(prtUnaffectedTriggers, t) })
}

func newPRTBlockInput(visibility string, runs map[string][]prtRun, workflow string) prtBlockInput {
	r, collected := runs[workflow]
	return prtBlockInput{visibility: visibility, runs: r, collected: collected}
}

func loadPRTRuns(prior engine.PriorPhase, repo string) map[string][]prtRun {
	var env struct {
		Data struct {
			Workflows map[string]*struct {
				WorkflowRuns []prtRun `json:"workflow_runs"`
			} `json:"workflows"`
		} `json:"data"`
	}
	if engine.ReadJSON(prior.Abs(engine.CollectPRTRuns(repo)), &env) != nil {
		return nil
	}
	runs := map[string][]prtRun{}
	for wf, r := range env.Data.Workflows {
		if r != nil {
			runs[engine.GHKey(wf)] = r.WorkflowRuns
		}
	}
	return runs
}
