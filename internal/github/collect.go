package github

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/praetorian-inc/trajan/internal/engine"
	"github.com/praetorian-inc/trajan/internal/ui"
)

// Backstops pathological non-catch-all globs in non-default branch selection.
const maxSelectedBranches = 64

var timeNow = time.Now

func Collect(ctx context.Context, cfg *engine.Config, locator string) (string, error) {
	scope, err := ParseScope(locator)
	if err != nil {
		return "", err
	}

	if cfg.Token == "" {
		return "", fmt.Errorf("%w for GitHub", engine.ErrNoCredential)
	}

	runDir, err := engine.MintRunDir(cfg, "gh", scope.Slug)
	if err != nil {
		return "", err
	}

	// The clone base lives under the run dir, which MintRunDir has just created.
	gh := newRouter(NewClient(cfg.BaseURL, cfg.Token, cfg.Insecure), cfg.ForceREST, runDir)
	defer closeRouter(gh)

	state, err := engine.LoadState(runDir)
	if err != nil {
		return "", err
	}
	if err := state.CheckPhase(engine.PhaseCollect); err != nil {
		return "", err
	}
	if err := engine.ClearStale(runDir, state, engine.PhaseCollect); err != nil {
		return "", err
	}
	state.Platform = "gh"
	state.Scope = scopeString(scope)
	state.Org = scope.Org
	state.SetInvocation(cfg.Invocation)
	if state.StartedAt == "" {
		state.StartedAt = engine.IsoformatUTC(timeNow())
	}

	out := cfg.Sink()
	out.PhaseHeader("Collect")

	timer := engine.StartPhaseTimer(engine.PhaseCollect, "collect")
	cp := engine.CurrentPhase{RunDir: runDir}

	collectErr := runCollect(ctx, cfg, gh, cp, scope, timer)

	rec := timer.Stop(collectErr)
	state.RecordPhase(rec)
	if err := state.Save(runDir); err != nil {
		return runDir, err
	}
	if collectErr != nil {
		return runDir, collectErr
	}
	out.Outcome("Collect complete", []ui.Count{
		{Label: "repos", N: rec.InputFiles},
		{Label: "degraded", N: len(rec.Errors)},
	}, engine.Elapsed(rec.DurationS))
	out.Note(runDir)
	return runDir, nil
}

// Org rulesets MUST precede workflow collection because non-default-branch
// selection consumes them.
func runCollect(ctx context.Context, cfg *engine.Config, gh GitHub, cp engine.CurrentPhase,
	scope Scope, timer *engine.PhaseTimer) error {
	org := scope.Org
	out := cfg.Sink()

	orgSurfaces := []struct {
		label string
		fn    func(context.Context) error
	}{
		{"org", func(ctx context.Context) error { return collectOrg(ctx, gh, cp, org) }},
		{"rulesets", func(ctx context.Context) error { return collectRulesets(ctx, gh, cp, org, "") }},
		{"secrets", func(ctx context.Context) error { return collectSecrets(ctx, gh, cp, org, "") }},
		{"variables", func(ctx context.Context) error { return collectVariables(ctx, gh, cp, org, "") }},
		{"runners", func(ctx context.Context) error { return collectRunners(ctx, gh, cp, org, "") }},
		{"apps", func(ctx context.Context) error { return collectApps(ctx, gh, cp, org) }},
	}

	// org surfaces, then the repository fan-out, then members: the row count is fixed
	// so the seq climbs to a total the operator can see coming.
	const total = 8
	seq := 0
	surface := func(label string, fn func(context.Context) error) {
		seq++
		sctx, tally := engine.WithSoftTally(ctx)
		err := fn(sctx)
		status, reason := tally.Surface()
		if err != nil {
			status, reason = "degraded", err.Error()
			appendErr(timer, fmt.Sprintf("%s: %v", label, err))
		}
		l := ui.RowLine{Seq: seq, Total: total, Label: label, Status: status, Note: reason}
		timer.AddSurface("org/"+label, status, reason)
		out.Row(l)
	}

	for _, s := range orgSurfaces {
		surface(s.label, s.fn)
	}

	repos, err := enumerateRepos(ctx, gh, scope)
	if err != nil {
		return err
	}
	repoNames := make([]string, 0, len(repos))
	for _, r := range repos {
		repoNames = append(repoNames, r.Repo)
	}
	slices.Sort(repoNames)

	// One row for the whole fan-out: a per-repo soft failure is already an entry in the
	// degraded count, and a repo that dropped out entirely is the row's own news. The
	// repo tally is the Outcome's job, not this row's.
	seq++
	repoRow := ui.RowLine{Seq: seq, Total: total, Label: "repositories", Status: "ok"}
	if cfg.RuleScope == engine.RuleScopeHierarchy {
		repoRow.Status, repoRow.Note = "skipped", engine.HierarchyScopeSkip
		timer.AddSurface("org/repositories", "skipped", engine.HierarchyScopeSkip)
	} else {
		failed, err := collectRepositories(ctx, cfg, gh, cp, repos, timer)
		if err != nil {
			return err
		}
		surfaceStatus := "ok"
		if failed > 0 {
			repoRow.Status, repoRow.Note = "failed", fmt.Sprintf("%d unreadable", failed)
			surfaceStatus = "degraded"
		}
		timer.AddSurface("org/repositories", surfaceStatus, repoRow.Note)
	}
	out.Row(repoRow)

	surface("members", func(ctx context.Context) error { return collectMembers(ctx, gh, cp, org, repoNames) })
	return nil
}

func collectRepositories(ctx context.Context, cfg *engine.Config, gh GitHub, cp engine.CurrentPhase,
	repos []repoTarget, timer *engine.PhaseTimer) (int, error) {
	timer.InputFiles = len(repos)

	tc := newTransitiveCache()

	results, err := engine.RunPartial(ctx, cfg.Concurrency, repos,
		func(ctx context.Context, r repoTarget) (int, error) {
			return collectOneRepo(ctx, cfg, gh, cp, r, tc, timer)
		},
		func(r repoTarget, e error) {
			appendErr(timer, fmt.Sprintf("%s: %v", r.Repo, e))
		},
	)
	if err != nil {
		return 0, err
	}
	written := 0
	for _, n := range results {
		written += n
	}
	timer.OutputFiles = written
	return len(repos) - len(results), nil
}

type repoTarget struct {
	Owner string
	Repo  string
}

// Rulesets + environments must precede workflow collection because branch
// selection consumes them; workflows are therefore collected last per repo.
func collectOneRepo(ctx context.Context, cfg *engine.Config, gh GitHub, cp engine.CurrentPhase,
	r repoTarget, tc *transitiveCache, timer *engine.PhaseTimer) (int, error) {
	org, repo := r.Owner, r.Repo

	sf := func(kind string, fn func(context.Context) error) {
		softSurface(ctx, timer, "repo/"+kind, repo+"/"+kind, fn)
	}

	sf("repo", func(ctx context.Context) error { return collectRepo(ctx, gh, cp, org, repo) })
	sf("actions-settings", func(ctx context.Context) error { return collectActionsSettings(ctx, gh, cp, org, repo) })
	sf("rulesets", func(ctx context.Context) error { return collectRulesets(ctx, gh, cp, org, repo) })
	sf("environments", func(ctx context.Context) error { return collectEnvironments(ctx, gh, cp, org, repo) })
	sf("secrets", func(ctx context.Context) error { return collectSecrets(ctx, gh, cp, org, repo) })
	sf("variables", func(ctx context.Context) error { return collectVariables(ctx, gh, cp, org, repo) })
	sf("runners", func(ctx context.Context) error { return collectRunners(ctx, gh, cp, org, repo) })
	sf("deploy-keys", func(ctx context.Context) error { return collectDeployKeys(ctx, gh, cp, org, repo) })
	sf("tags", func(ctx context.Context) error { return collectTags(ctx, gh, cp, org, repo) })

	def := defaultBranch(cp, repo)

	written := 0
	stats, err := collectRepoWorkflows(ctx, gh, cp, tc, org, repo, def, true)
	if err != nil {
		return written, err
	}
	written += stats.total()
	prtWorkflows := stats.PRTWorkflows

	selected, selErrs := selectBranchesToScan(ctx, cfg, gh, cp, org, repo, def)
	selected, slugErrs := dropAmbiguousBranchSlugs(repo, selected)
	selErrs = append(selErrs, slugErrs...)
	for _, e := range selErrs {
		appendErr(timer, e)
	}
	sf("branches", func(ctx context.Context) error {
		return collectBranchInventory(cp, org, repo, def, selected, len(selErrs) > 0)
	})
	for _, b := range selected {
		stats, err := collectRepoWorkflows(ctx, gh, cp, tc, org, repo, b, false)
		if err != nil {
			return written, err
		}
		written += stats.total()
		prtWorkflows = append(prtWorkflows, stats.PRTWorkflows...)
	}
	slices.Sort(prtWorkflows)
	prtWorkflows = slices.Compact(prtWorkflows)
	sf("prt-runs", func(ctx context.Context) error {
		return collectPRTRuns(ctx, gh, cp, org, repo, cfg.BaseURL, prtWorkflows)
	})
	return written, nil
}

func dropAmbiguousBranchSlugs(repo string, branches []string) ([]string, []string) {
	taken := make(map[string]string, len(branches))
	kept := make([]string, 0, len(branches))
	var errs []string
	for _, b := range branches {
		slug := engine.BranchDirSlug(b)
		if prev, dup := taken[slug]; dup {
			errs = append(errs, fmt.Sprintf("%s: branch %q shares the directory slug of %q and was skipped", repo, b, prev))
			continue
		}
		taken[slug] = b
		kept = append(kept, b)
	}
	return kept, errs
}

func selectBranchesToScan(ctx context.Context, cfg *engine.Config, gh GitHub, cp engine.CurrentPhase,
	org, repo, def string) ([]string, []string) {
	if cfg.DefaultBranchOnly {
		return nil, nil
	}
	if gitActive(gh) {
		branches, err := listBranches(ctx, gh, org, repo)
		if err != nil {
			var ghErr *GhError
			if asGhError(err, &ghErr) {
				return nil, []string{fmt.Sprintf("%s: branch enumeration unavailable (%v)", repo, err)}
			}
			return nil, []string{fmt.Sprintf("%s: branch enumeration failed (%v)", repo, err)}
		}
		var out []string
		for _, b := range branches {
			if b != def {
				out = append(out, b)
			}
		}
		slices.Sort(out)
		if len(out) > maxSelectedBranches {
			return out[:maxSelectedBranches],
				[]string{fmt.Sprintf("branch selection truncated at %d for %s", maxSelectedBranches, repo)}
		}
		return out, nil
	}
	return selectNonDefaultBranches(ctx, gh, cp, org, repo, def)
}

// Gates the all-branches path: false under forced-REST or when git is
// unavailable, so those runs keep the cost-driven REST branch selection.
func gitActive(gh GitHub) bool {
	r, ok := gh.(*router)
	return ok && r.git != nil
}

func enumerateRepos(ctx context.Context, gh GitHub, scope Scope) ([]repoTarget, error) {
	if scope.Repo != "" {
		return []repoTarget{{Owner: scope.Org, Repo: scope.Repo}}, nil
	}
	items, err := gh.Paginate(ctx, "/orgs/"+scope.Org+"/repos", url.Values{"type": []string{"all"}}, 100)
	if err != nil {
		return nil, err
	}
	out := make([]repoTarget, 0, len(items))
	for _, raw := range items {
		var r struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &r); err != nil || r.Name == "" {
			continue
		}
		out = append(out, repoTarget{Owner: scope.Org, Repo: r.Name})
	}
	return out, nil
}

// Reuses the already-collected repo bundle rather than re-querying.
func defaultBranch(cp engine.CurrentPhase, repo string) string {
	var env struct {
		Data struct {
			Repo struct {
				DefaultBranch string `json:"default_branch"`
			} `json:"repo"`
		} `json:"data"`
	}
	if err := engine.ReadJSON(filepath.Join(cp.RunDir, engine.CollectRepo(repo)), &env); err == nil {
		if env.Data.Repo.DefaultBranch != "" {
			return env.Data.Repo.DefaultBranch
		}
	}
	return "main"
}

func repoVisibility(runDir, repo string) string {
	var env struct {
		Data struct {
			Repo struct {
				Visibility string `json:"visibility"`
			} `json:"repo"`
		} `json:"data"`
	}
	_ = engine.ReadJSON(filepath.Join(runDir, engine.CollectRepo(repo)), &env)
	return env.Data.Repo.Visibility
}

// Optional surfaces must never abort the run, so every failure is recorded and
// swallowed here. Workflow collection propagates hard errors itself.
func softSurface(ctx context.Context, timer *engine.PhaseTimer, surface, label string, fn func(context.Context) error) {
	sctx, tally := engine.WithSoftTally(ctx)
	if err := fn(sctx); err != nil {
		appendErr(timer, fmt.Sprintf("%s: %v", label, err))
		timer.AddSurface(surface, "degraded", err.Error())
		return
	}
	status, reason := tally.Surface()
	timer.AddSurface(surface, status, reason)
}

func appendErr(timer *engine.PhaseTimer, msg string) {
	timer.AddError(msg)
	// Debug, not Warn: the phase closes with a degraded count and the full list lands
	// in _meta.json, so a per-repo soft failure need not shout mid-run.
	slog.Debug("collect surface degraded", "detail", msg)
}

func scopeString(s Scope) string {
	if s.Repo != "" {
		return s.Org + "/" + s.Repo
	}
	return s.Org
}

// The "sha" key is always present, serialized as null when sha is nil.
func collectedMeta(collector, sourceAPI, path, collectedAt string, sha *string) map[string]any {
	var shaVal any
	if sha != nil {
		shaVal = *sha
	}
	return map[string]any{
		"collected_at": collectedAt,
		"collector":    collector,
		"source":       map[string]any{"api": sourceAPI, "path": path},
		"sha":          shaVal,
	}
}

// Maps "" to nil so an empty sha serializes as null.
func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func decodeUTF8Replace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

// The branch list is otherwise consumed in-memory by workflow collection and
// never lands on disk, leaving normalize with only the repo's default_branch.
func collectBranchInventory(cp engine.CurrentPhase, org, repo, def string,
	nonDefault []string, degraded bool) error {
	branches := make([]string, 0, len(nonDefault)+1)
	if def != "" {
		branches = append(branches, def)
	}
	branches = append(branches, nonDefault...)

	data := map[string]any{
		"repo":           repo,
		"default_branch": def,
		"branches":       branches,
	}
	if degraded {
		data["_unavailable"] = true
	}
	return envelope(cp, engine.CollectBranches(repo), "00_collect_branches.py",
		fmt.Sprintf("/repos/%s/%s/branches", org, repo), data)
}

func selectNonDefaultBranches(ctx context.Context, gh GitHub, cp engine.CurrentPhase,
	org, repo, def string) ([]string, []string) {
	var errs []string

	branches, err := listBranches(ctx, gh, org, repo)
	if err != nil {
		var ghErr *GhError
		if asGhError(err, &ghErr) {
			return nil, []string{fmt.Sprintf("%s: branch enumeration unavailable (%v)", repo, err)}
		}
		return nil, []string{fmt.Sprintf("%s: branch enumeration failed (%v)", repo, err)}
	}

	repoRS := readRulesets(cp, engine.CollectRulesetsRepo(repo))
	orgRS := readRulesets(cp, engine.CollectRulesetsOrg(org))
	envs := readEnvironments(cp, repo)

	repoID, repoProps := readRepoIdentity(cp, repo)

	selected, selErrs := selectBranches(branches, def, repo, repoRS, orgRS, envs, repoID, repoProps)
	errs = append(errs, selErrs...)
	return selected, errs
}

func listBranches(ctx context.Context, gh GitHub, org, repo string) ([]string, error) {
	items, err := gh.Paginate(ctx, "/repos/"+org+"/"+repo+"/branches", nil, 100)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		var b struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &b); err == nil && b.Name != "" {
			out = append(out, b.Name)
		}
	}
	return out, nil
}

type refNameCond struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type repoNameCond struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type repoIDCond struct {
	RepositoryIDs []int64 `json:"repository_ids"`
}

type repoPropEntry struct {
	Name           string   `json:"name"`
	PropertyValues []string `json:"property_values"`
}

type repoPropCond struct {
	Include []repoPropEntry `json:"include"`
	Exclude []repoPropEntry `json:"exclude"`
}

type rulesetConditions struct {
	RefName            *refNameCond  `json:"ref_name"`
	RepositoryName     *repoNameCond `json:"repository_name"`
	RepositoryID       *repoIDCond   `json:"repository_id"`
	RepositoryProperty *repoPropCond `json:"repository_property"`
}

type ruleset struct {
	Enforcement string            `json:"enforcement"`
	Conditions  rulesetConditions `json:"conditions"`
	scopeIsOrg  bool
}

type deploymentBranchPolicy struct {
	CustomBranchPolicies bool `json:"custom_branch_policies"`
}

type envBranchPolicy struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type environment struct {
	dbp      *deploymentBranchPolicy
	patterns []envBranchPolicy
}

func readRulesets(cp engine.CurrentPhase, rel string) []ruleset {
	var env struct {
		Data struct {
			Scope    string            `json:"scope"`
			Rulesets []json.RawMessage `json:"rulesets"`
		} `json:"data"`
	}
	if err := engine.ReadJSON(filepath.Join(cp.RunDir, rel), &env); err != nil {
		return nil
	}
	isOrg := env.Data.Scope == "org"
	out := make([]ruleset, 0, len(env.Data.Rulesets))
	for _, raw := range env.Data.Rulesets {
		var rs ruleset
		if err := json.Unmarshal(raw, &rs); err != nil {
			continue
		}
		rs.scopeIsOrg = isOrg
		out = append(out, rs)
	}
	return out
}

func readEnvironments(cp engine.CurrentPhase, repo string) []environment {
	dir := filepath.Dir(filepath.Join(cp.RunDir, engine.CollectEnvironment(repo, "_")))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []environment
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var env struct {
			Data struct {
				Base struct {
					DeploymentBranchPolicy *deploymentBranchPolicy `json:"deployment_branch_policy"`
				} `json:"base"`
				BranchPolicies struct {
					BranchPolicies []envBranchPolicy `json:"branch_policies"`
				} `json:"branch_policies"`
			} `json:"data"`
		}
		if err := engine.ReadJSON(filepath.Join(dir, e.Name()), &env); err != nil {
			continue
		}
		out = append(out, environment{
			dbp:      env.Data.Base.DeploymentBranchPolicy,
			patterns: env.Data.BranchPolicies.BranchPolicies,
		})
	}
	return out
}

// Absent properties return nil, on which the by-property org-ruleset gate fails closed.
func readRepoIdentity(cp engine.CurrentPhase, repo string) (int64, map[string]string) {
	var env struct {
		Data struct {
			Repo struct {
				ID int64 `json:"id"`
			} `json:"repo"`
			Properties []struct {
				PropertyName string `json:"property_name"`
				Value        string `json:"value"`
			} `json:"properties"`
		} `json:"data"`
	}
	if err := engine.ReadJSON(filepath.Join(cp.RunDir, engine.CollectRepo(repo)), &env); err != nil {
		return 0, nil
	}
	var props map[string]string
	if len(env.Data.Properties) > 0 {
		props = make(map[string]string, len(env.Data.Properties))
		for _, p := range env.Data.Properties {
			props[p.PropertyName] = p.Value
		}
	}
	return env.Data.Repo.ID, props
}

func selectBranches(branches []string, def, repoName string,
	repoRS, orgRS []ruleset, envs []environment,
	repoID int64, repoProps map[string]string) (selected []string, errs []string) {
	seen := map[string]bool{}
	for _, b := range branches {
		if b == def {
			continue
		}
		hit := false
		for _, rs := range repoRS {
			if rulesetSelectsBranch(rs, b, def, "", 0, nil) {
				hit = true
				break
			}
		}
		if !hit {
			for _, rs := range orgRS {
				if rulesetSelectsBranch(rs, b, def, repoName, repoID, repoProps) {
					hit = true
					break
				}
			}
		}
		if !hit {
			for _, e := range envs {
				if envSelectsBranch(e, b, def) {
					hit = true
					break
				}
			}
		}
		if hit && !seen[b] {
			seen[b] = true
			selected = append(selected, b)
		}
	}
	slices.Sort(selected)
	if len(selected) > maxSelectedBranches {
		errs = append(errs, fmt.Sprintf("branch selection truncated at %d for %s", maxSelectedBranches, repoName))
		selected = selected[:maxSelectedBranches]
	}
	return
}

func rulesetSelectsBranch(rs ruleset, branch, def, repoName string, repoID int64, repoProps map[string]string) bool {
	if rs.Enforcement != "active" {
		return false
	}
	if rs.Conditions.RefName == nil {
		return false
	}
	inc := rs.Conditions.RefName.Include
	exc := rs.Conditions.RefName.Exclude
	if !refMatchAnyNonCatchall(branch, def, inc) {
		return false
	}
	if len(exc) > 0 && refMatchAny(branch, def, exc) {
		return false
	}
	if rs.scopeIsOrg && !orgRepoGate(rs.Conditions, repoName, repoID, repoProps) {
		return false
	}
	return true
}

// The org-ruleset repo-scoping conditions are mutually exclusive; unresolvable
// id/property data fails closed.
func orgRepoGate(c rulesetConditions, repoName string, repoID int64, repoProps map[string]string) bool {
	switch {
	case c.RepositoryName != nil:
		rn := c.RepositoryName
		if len(rn.Include) > 0 && !slices.Contains(rn.Include, "~ALL") && !refMatchAny(repoName, "", rn.Include) {
			return false
		}
		if len(rn.Exclude) > 0 && refMatchAny(repoName, "", rn.Exclude) {
			return false
		}
		return true
	case c.RepositoryID != nil:
		if repoID == 0 {
			return false
		}
		for _, id := range c.RepositoryID.RepositoryIDs {
			if id == repoID {
				return true
			}
		}
		return false
	case c.RepositoryProperty != nil:
		if repoProps == nil {
			return false
		}
		if len(c.RepositoryProperty.Include) > 0 && !propAny(c.RepositoryProperty.Include, repoProps) {
			return false
		}
		if len(c.RepositoryProperty.Exclude) > 0 && propAny(c.RepositoryProperty.Exclude, repoProps) {
			return false
		}
		return true
	default:
		return true
	}
}

func propAny(entries []repoPropEntry, repoProps map[string]string) bool {
	for _, e := range entries {
		v, ok := repoProps[e.Name]
		if !ok {
			continue
		}
		if slices.Contains(e.PropertyValues, v) {
			return true
		}
	}
	return false
}

func envSelectsBranch(e environment, branch, def string) bool {
	if e.dbp == nil || !e.dbp.CustomBranchPolicies {
		return false
	}
	for _, p := range e.patterns {
		if p.Type != "branch" {
			continue
		}
		if !isCatchAll(p.Name) && refMatch(branch, def, p.Name) {
			return true
		}
	}
	return false
}

const (
	headsNamespace = "refs/heads/"
	tagsNamespace  = "refs/tags/"
)

func refMatch(branch, def, pat string) bool {
	return refMatchIn(branch, def, headsNamespace, pat)
}

func refMatchIn(name, def, namespace, pat string) bool {
	switch pat {
	case "~ALL":
		return true
	case "~DEFAULT_BRANCH":
		return name == def
	case name:
		return true
	}
	if fnmatchSlash(name, pat) {
		return true
	}
	if strings.HasPrefix(pat, namespace) && fnmatchSlash(namespace+name, pat) {
		return true
	}
	return false
}

func refMatchAny(branch, def string, pats []string) bool {
	return refMatchAnyIn(branch, def, headsNamespace, pats)
}

func refMatchAnyIn(name, def, namespace string, pats []string) bool {
	for _, p := range pats {
		if refMatchIn(name, def, namespace, p) {
			return true
		}
	}
	return false
}

func isCatchAll(pat string) bool {
	switch pat {
	case "~ALL", "~DEFAULT_BRANCH", "*", "**", "refs/heads/*", "refs/heads/**":
		return true
	}
	return false
}

func refMatchAnyNonCatchall(branch, def string, pats []string) bool {
	for _, p := range pats {
		if !isCatchAll(p) && refMatch(branch, def, p) {
			return true
		}
	}
	return false
}

// Slash-aware glob (* does not cross /), unlike a plain fnmatch which over-matches.
func fnmatchSlash(s, pat string) bool {
	re, err := globToRegexp(pat)
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

func globToRegexp(pat string) (*regexp.Regexp, error) {
	globMu.Lock()
	if re, ok := globCache[pat]; ok {
		globMu.Unlock()
		return re, nil
	}
	globMu.Unlock()
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	globMu.Lock()
	globCache[pat] = re
	globMu.Unlock()
	return re, nil
}
