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
	prtBlockName        = "GitHub's pull_request_target default block (public repos, from 2026-12-02)"
	prtPolicyOverride   = "unless an Actions policy re-allows it"
)

var prtUnaffectedTriggers = []string{"issue_comment", "pull_request_review", "pull_request_review_comment"}

type prtRun struct {
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	CreatedAt  time.Time `json:"created_at"`
}

// collected tells a workflow with no runs apart from one whose history was
// never collected or could not be read. nonDefaultBranch marks a copy of the
// workflow on a branch other than the default: on github.com and GHE.com,
// pull_request_target runs the default branch's copy, so run history never
// applies to it. On GHES it may run the PR base branch's copy, so a GHES repo
// reports the GHES reason instead. cloud is true only when collect's run-history
// file exists and does not record GitHub Enterprise Server (github.com or
// GHE.com); a scan with no file (e.g. collected before this feature) leaves the
// instance unknown, so the non-default-branch reason is not claimed.
// newPRTBlockInput derives it from the loaded runs map being non-nil.
type prtBlockInput struct {
	visibility       string
	ghes             bool
	cloud            bool
	runs             []prtRun
	collected        bool
	nonDefaultBranch bool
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

// A queued, waiting, requested or pending run has not started and can still end
// startup_failure, so only an in-progress or completed run shows the trigger runs.
func prtRunStarted(r prtRun) bool {
	return r.Status == "in_progress" || (r.Status == "completed" && !prtRunFailedToStart(r))
}

// Evidence only: the result never changes what a workflow is triggered by.
func prtBlockEvidence(triggers []string, in prtBlockInput) (status, sentence string) {
	var conclusion string
	switch {
	case !slices.Contains(triggers, "pull_request_target"):
		status = prtNotApplicable
		conclusion = prtBlockName + " does not apply to this workflow: it has no pull_request_target trigger."
	case in.ghes:
		status = prtNotApplicable
		conclusion = prtBlockName + " does not apply: the repo is on GitHub Enterprise Server, which has no such block."
	case in.nonDefaultBranch && in.cloud:
		status = prtNotApplicable
		conclusion = prtBlockName + " does not apply to this copy of the workflow: pull_request_target runs the default branch's copy of a workflow file, not this branch's copy."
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

// The sentences are fixed per status because they are hashed into the finding
// fingerprint, so they carry no run dates or counts.
func prtRunsVerdict(runs []prtRun) (status, sentence string) {
	postBlock := slices.ContainsFunc(runs, func(r prtRun) bool { return !r.CreatedAt.Before(prtDefaultBlockStart) })
	switch {
	case prtRunsBlocked(runs):
		return prtLikelyBlocked, "The 3 newest pull_request_target runs all failed to start (startup_failure) after GitHub's default block began on 2026-12-02, so the trigger is likely blocked " + prtPolicyOverride + "."
	case !postBlock:
		return prtNotRunSinceBlock, "No pull_request_target run has happened since GitHub's default block began on 2026-12-02. GitHub blocks it by default on public repos " + prtPolicyOverride + "; this is not confirmed."
	case prtRunStarted(runs[0]):
		return prtLive, "The newest pull_request_target run started after GitHub's default block began on 2026-12-02, so the trigger is live."
	}
	return prtHistoryUnknown, "The pull_request_target run history is inconclusive, so whether " + prtBlockName + " applies is not established."
}

func unaffectedTriggers(triggers []string) []string {
	return slices.DeleteFunc(slices.Clone(triggers), func(t string) bool { return !slices.Contains(prtUnaffectedTriggers, t) })
}

func newPRTBlockInput(visibility string, ghes bool, runs map[string][]prtRun, workflow string) prtBlockInput {
	r, collected := runs[workflow]
	return prtBlockInput{visibility: visibility, ghes: ghes, cloud: !ghes && runs != nil, runs: r, collected: collected}
}

// ghes reports the instance kind collect recorded; normalize may run without
// the --url collect used.
func loadPRTRuns(prior engine.PriorPhase, repo string) (runs map[string][]prtRun, ghes bool) {
	var env struct {
		Data struct {
			EnterpriseServer bool `json:"enterprise_server"`
			Workflows        map[string]*struct {
				WorkflowRuns []prtRun `json:"workflow_runs"`
			} `json:"workflows"`
		} `json:"data"`
	}
	if engine.ReadJSON(prior.Abs(engine.CollectPRTRuns(repo)), &env) != nil || env.Data.Workflows == nil {
		return nil, false
	}
	runs = map[string][]prtRun{}
	for wf, r := range env.Data.Workflows {
		if r != nil {
			runs[engine.GHKey(wf)] = r.WorkflowRuns
		}
	}
	return runs, env.Data.EnterpriseServer
}
