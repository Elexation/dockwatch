package hub

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/registry"
	"github.com/elexation/dockwatch/internal/store"
)

// fakeTimer hands ticks to the loop on demand and reports each Reset over a channel for race-free assertions.
type fakeTimer struct {
	c     chan time.Time
	reset chan time.Duration
}

func newFakeTimer() *fakeTimer {
	return &fakeTimer{c: make(chan time.Time, 1), reset: make(chan time.Duration, 8)}
}

func (f *fakeTimer) C() <-chan time.Time        { return f.c }
func (f *fakeTimer) Reset(d time.Duration) bool { f.reset <- d; return true }
func (f *fakeTimer) Stop() bool                 { return true }
func (f *fakeTimer) fire()                      { f.c <- time.Unix(0, 0) }

// fixedLocal is a localReader yielding a preset container set.
type fixedLocal struct{ containers []inventory.Container }

func (f fixedLocal) Read(context.Context) (inventory.Inventory, error) {
	return inventory.Inventory{V: inventory.WireVersion, Host: "local", Docker: inventory.DockerOK, Containers: f.containers}, nil
}

func TestDedupTracksDigestPerHost(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), time.Hour, nil, nil)

	// Same tag on two hosts, pulled at different times.
	invs := []inventory.Inventory{
		{Host: "local", Containers: []inventory.Container{
			{Name: "nginx", Image: "nginx:latest", State: "running", RepoDigests: []string{"nginx@sha256:new"}},
		}},
		{Host: "pi4", Containers: []inventory.Container{
			{Name: "nginx", Image: "nginx:latest", State: "running", RepoDigests: []string{"nginx@sha256:old"}},
		}},
	}
	agg := s.dedup(invs)["nginx:latest"]
	if agg == nil {
		t.Fatal("nginx:latest missing from dedup")
	}

	got := agg.staleHosts("sha256:new")
	if len(got) != 1 || got[0] != "pi4" {
		t.Errorf("staleHosts = %v, want [pi4]; naming a host already on the new digest sends it to do nothing", got)
	}
	if got := agg.staleHosts("sha256:newer"); len(got) != 2 {
		t.Errorf("staleHosts = %v, want both hosts once the registry moves past both", got)
	}
	if got := agg.staleHosts(""); len(got) != 0 {
		t.Errorf("staleHosts = %v, want none when the registry digest is unknown", got)
	}
}

func TestStaleHostsSkipsUnreadableDigest(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), time.Hour, nil, nil)

	// pi4 reports no repo digest (a local build or loaded image): unknown, not stale.
	invs := []inventory.Inventory{
		{Host: "local", Containers: []inventory.Container{
			{Name: "nginx", Image: "nginx:latest", State: "running", RepoDigests: []string{"nginx@sha256:new"}},
		}},
		{Host: "pi4", Containers: []inventory.Container{
			{Name: "nginx", Image: "nginx:latest", State: "running"},
		}},
	}
	agg := s.dedup(invs)["nginx:latest"]
	if got := agg.staleHosts("sha256:new"); len(got) != 0 {
		t.Errorf("staleHosts = %v, want none; an unreadable running digest must not read as stale", got)
	}
}

func TestMergeGate(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), time.Hour, nil, nil)
	s.startup = func() time.Duration { return 0 }
	ft := newFakeTimer()
	s.newTimer = func(time.Duration) schedTimer { return ft }

	started := make(chan struct{})
	release := make(chan struct{})
	var count atomic.Int32
	s.cycle = func(context.Context, bool) {
		count.Add(1)
		started <- struct{}{}
		<-release
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	ft.fire()
	<-started   // cycle is now running and blocked
	s.Trigger() // two triggers during the run...
	s.Trigger() // ...must collapse to zero additional cycles
	close(release)
	<-ft.reset // afterCycle finished (doorbell drained, timer reset)

	if got := count.Load(); got != 1 {
		t.Errorf("cycle ran %d times, want 1 (triggers merged)", got)
	}
}

func TestRunningAndLastCycle(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), time.Hour, nil, nil)
	s.startup = func() time.Duration { return 0 }
	ft := newFakeTimer()
	s.newTimer = func(time.Duration) schedTimer { return ft }

	if s.Running() || !s.LastCycle().IsZero() {
		t.Fatal("fresh scheduler must be idle with a zero LastCycle")
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var sawRunning atomic.Bool
	s.cycle = func(context.Context, bool) {
		sawRunning.Store(s.Running())
		started <- struct{}{}
		<-release
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	before := time.Now()
	s.Trigger()
	<-started // cycle is in flight and blocked
	if !s.Running() {
		t.Error("Running() = false during a cycle")
	}
	close(release)
	<-ft.reset // afterCycle finished, so fire() has stamped completion

	if !sawRunning.Load() {
		t.Error("running flag was not set before the cycle body ran")
	}
	if s.Running() {
		t.Error("Running() = true after the cycle completed")
	}
	if last := s.LastCycle(); last.Before(before) {
		t.Errorf("LastCycle = %v, want at or after %v", last, before)
	}
}

func TestTimerReset(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), 42*time.Minute, nil, nil)
	s.startup = func() time.Duration { return 0 }
	s.cycle = func(context.Context, bool) {}
	ft := newFakeTimer()
	s.newTimer = func(time.Duration) schedTimer { return ft }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	ft.fire() // timer branch
	if got := <-ft.reset; got != s.interval {
		t.Errorf("reset after timer = %v, want %v", got, s.interval)
	}
	s.Trigger() // doorbell branch
	if got := <-ft.reset; got != s.interval {
		t.Errorf("reset after trigger = %v, want %v", got, s.interval)
	}
}

func TestRunCycleFilter(t *testing.T) {
	const semverRef = "gitea/gitea:1.24.3"
	giteaRepo, _ := repoOf(semverRef)
	reg := &fakeReg{
		tags:    map[string][]string{giteaRepo: {"1.24.3", "1.25.0"}},
		digests: map[string]string{semverRef: "sha256:idx"},
	}
	local := fixedLocal{containers: []inventory.Container{
		{Image: semverRef, State: "running", RepoDigests: []string{"repo@sha256:local"}},
		{Image: "redis:7", State: "running", RepoDigests: []string{"repo@sha256:local"}, Labels: map[string]string{"dw.watch": "false"}},
		{Image: "nginx:1.25", State: "exited", RepoDigests: []string{"repo@sha256:local"}},
		{Image: "myapp:1.0", State: "running"}, // no repo digests => LOCAL
	}}

	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	got, found, err := st.GetCheck(semverRef)
	if err != nil || !found {
		t.Fatalf("semver ref: found=%v err=%v", found, err)
	}
	if got.Kind != KindSemver.String() || got.Status != store.StatusOK || got.Latest != "1.25.0" || got.UpdateKind != "minor" {
		t.Errorf("semver result = %+v", got)
	}

	loc, found, _ := st.GetCheck("myapp:1.0")
	if !found || loc.Kind != KindLocal.String() || loc.Status != store.StatusOK {
		t.Errorf("local result = %+v found=%v", loc, found)
	}
	if reg.listN != 1 || reg.digN != 1 {
		t.Errorf("registry calls = (list %d, digest %d), want (1,1): only the semver ref is checkable", reg.listN, reg.digN)
	}

	for _, ref := range []string{"redis:7", "nginx:1.25"} {
		if _, found, _ := st.GetCheck(ref); found {
			t.Errorf("%s was persisted; want filtered out", ref)
		}
	}
}

func TestRunCycleChecksPinnedTag(t *testing.T) {
	const tagRef = "cloudflare/cloudflared:2026.10.3"
	repo, _ := repoOf(tagRef)
	reg := &fakeReg{
		tags:    map[string][]string{repo: {"2026.10.3", "2026.11.0"}},
		digests: map[string]string{tagRef: "sha256:idx"},
	}
	pin := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	local := fixedLocal{containers: []inventory.Container{
		{Image: tagRef + "@" + pin, State: "running", RepoDigests: []string{"cloudflare/cloudflared@" + pin}},
	}}

	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	got, found, err := st.GetCheck(tagRef)
	if err != nil || !found {
		t.Fatalf("pinned image not checked under its tag: found=%v err=%v", found, err)
	}
	// An empty RegistryDigest would mean the digest was looked up by the pin,
	// which always answers with itself and hides every republish.
	if got.Kind != KindSemver.String() || got.Latest != "2026.11.0" || got.RegistryDigest != "sha256:idx" {
		t.Errorf("pinned result = %+v, want SEMVER, latest 2026.11.0, the tag's digest", got)
	}
}

func TestRunCycleForceBypassesCache(t *testing.T) {
	const ref = "gitea/gitea:1.24.3"
	repo, _ := repoOf(ref)
	reg := &fakeReg{tags: map[string][]string{repo: {"1.24.3"}}, digests: map[string]string{ref: "sha256:idx"}}
	local := fixedLocal{containers: []inventory.Container{{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"}}}}

	st := openStore(t)
	if err := st.PutCheck(store.CheckResult{Ref: ref, Status: store.StatusOK, CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s := newPipelineScheduler(t, local, reg, st)

	s.runCycle(context.Background(), false)
	if reg.listN != 0 {
		t.Errorf("fresh ref rechecked without force (listN=%d)", reg.listN)
	}
	s.runCycle(context.Background(), true)
	if reg.listN != 1 {
		t.Errorf("force did not bypass the cache (listN=%d, want 1)", reg.listN)
	}
}

func TestRunCycleRateLimitCooldown(t *testing.T) {
	reg := &fakeReg{digErr: registry.ErrRateLimited}
	local := fixedLocal{containers: []inventory.Container{
		{Image: "nginx:latest", State: "running", RepoDigests: []string{"repo@sha256:local"}},
		{Image: "redis:latest", State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}

	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	if reg.digN != 1 {
		t.Errorf("registry hit %d times, want 1 (cooldown skips the rest of the registry)", reg.digN)
	}
	for _, ref := range []string{"nginx:latest", "redis:latest"} {
		r, found, _ := st.GetCheck(ref)
		if !found || r.Status != store.StatusRateLimited {
			t.Errorf("%s status = %q found=%v, want rate-limited", ref, r.Status, found)
		}
	}
}

func TestRunCycleTagFilterFromLabel(t *testing.T) {
	const ref = "gitea/gitea:1.24.3"
	repo, _ := repoOf(ref)
	reg := &fakeReg{
		// 2024.11.2 shares the scheme; only the label's filter excludes it.
		tags:    map[string][]string{repo: {"1.24.3", "1.25.0", "2024.11.2"}},
		digests: map[string]string{ref: "sha256:idx"},
	}
	local := fixedLocal{containers: []inventory.Container{
		{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"},
			Labels: map[string]string{"dw.tags": `1\.\d+\.\d+`}},
	}}

	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	got, found, _ := st.GetCheck(ref)
	if !found || got.Latest != "1.25.0" || got.TagFilter != `1\.\d+\.\d+` {
		t.Errorf("filtered check = %+v found=%v, want latest 1.25.0 with the filter recorded", got, found)
	}
}

func TestRunCycleRepublishedStamp(t *testing.T) {
	const ref = "nginx:latest"
	built := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	reg := &fakeReg{
		digests: map[string]string{ref: "sha256:d1"},
		created: map[string]time.Time{ref: built},
	}
	local := fixedLocal{containers: []inventory.Container{
		{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)

	// The first observation fetches the registry's build date.
	s.runCycle(context.Background(), false)
	got, _, _ := st.GetCheck(ref)
	if !got.RepublishedAt.Equal(built) || got.RepublishedEstimated {
		t.Errorf("first check = %v estimated=%v, want %v estimated=false", got.RepublishedAt, got.RepublishedEstimated, built)
	}
	if reg.createdN != 1 {
		t.Errorf("createdN = %d, want 1", reg.createdN)
	}

	// An unchanged digest neither refetches nor restamps.
	s.runCycle(context.Background(), true)
	if got, _, _ = st.GetCheck(ref); !got.RepublishedAt.Equal(built) {
		t.Errorf("unchanged digest moved the date to %v", got.RepublishedAt)
	}
	if reg.createdN != 1 {
		t.Errorf("createdN = %d after an unchanged recheck, want 1", reg.createdN)
	}

	// A new digest restamps from the registry.
	built2 := built.Add(48 * time.Hour)
	reg.digests[ref] = "sha256:d2"
	reg.created[ref] = built2
	s.runCycle(context.Background(), true)
	if got, _, _ = st.GetCheck(ref); !got.RepublishedAt.Equal(built2) || got.RepublishedEstimated {
		t.Errorf("republish = %v estimated=%v, want %v estimated=false", got.RepublishedAt, got.RepublishedEstimated, built2)
	}
}

func TestRunCycleRepublishedFallback(t *testing.T) {
	const ref = "nginx:latest"
	// No created entry: the registry reports a zeroed build date.
	reg := &fakeReg{digests: map[string]string{ref: "sha256:d1"}}
	local := fixedLocal{containers: []inventory.Container{
		{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	got, _, _ := st.GetCheck(ref)
	if got.RepublishedAt.IsZero() || !got.RepublishedEstimated {
		t.Errorf("fallback = %v estimated=%v, want the cycle time with estimated=true", got.RepublishedAt, got.RepublishedEstimated)
	}
}

func TestRunCycleRepublishedCarry(t *testing.T) {
	stamp := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	reg := &fakeReg{digErr: registry.ErrRateLimited}
	local := fixedLocal{containers: []inventory.Container{
		{Image: "nginx:latest", State: "running", RepoDigests: []string{"repo@sha256:local"}},
		{Image: "redis:latest", State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	for _, ref := range []string{"nginx:latest", "redis:latest"} {
		if err := st.PutCheck(store.CheckResult{Ref: ref, Kind: "DIGEST", Status: store.StatusOK,
			RegistryDigest: "sha256:d1", RepublishedAt: stamp, CheckedAt: time.Now().Add(-2 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	s := newPipelineScheduler(t, local, reg, st)

	// One ref fails the check, the other hits the cooldown shortcut; both keep the date.
	s.runCycle(context.Background(), false)
	for _, ref := range []string{"nginx:latest", "redis:latest"} {
		got, _, _ := st.GetCheck(ref)
		if got.Status != store.StatusRateLimited || !got.RepublishedAt.Equal(stamp) {
			t.Errorf("%s during the gap = %q %v, want rate-limited with the date kept", ref, got.Status, got.RepublishedAt)
		}
	}

	// Recovery with the same digest keeps the date without a Created refetch.
	reg.digErr = nil
	reg.digests = map[string]string{"nginx:latest": "sha256:d1", "redis:latest": "sha256:d1"}
	s.runCycle(context.Background(), false)
	for _, ref := range []string{"nginx:latest", "redis:latest"} {
		got, _, _ := st.GetCheck(ref)
		if got.Status != store.StatusOK || !got.RepublishedAt.Equal(stamp) {
			t.Errorf("%s after recovery = %q %v, want ok with the date kept", ref, got.Status, got.RepublishedAt)
		}
	}
	if reg.createdN != 0 {
		t.Errorf("createdN = %d, want 0: a blip must not refetch the build date", reg.createdN)
	}
}

func TestRunCycleCreatedRateLimitPausesOnlyDateLookups(t *testing.T) {
	refs := []string{"nginx:latest", "redis:latest"}
	reg := &fakeReg{
		digests:    map[string]string{refs[0]: "sha256:d1", refs[1]: "sha256:d1"},
		createdErr: registry.ErrRateLimited,
	}
	local := fixedLocal{containers: []inventory.Container{
		{Image: refs[0], State: "running", RepoDigests: []string{"repo@sha256:local"}},
		{Image: refs[1], State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	s.runCycle(context.Background(), false)

	// The date lookup is a counted GET; its 429 must not stop the uncounted HEAD checks.
	if reg.digN != 2 || reg.createdN != 1 {
		t.Errorf("digN=%d createdN=%d, want 2 and 1: only date lookups pause after a Created 429", reg.digN, reg.createdN)
	}
	for _, ref := range refs {
		got, _, _ := st.GetCheck(ref)
		if got.Status != store.StatusOK || got.RegistryDigest != "sha256:d1" || !got.RepublishedAt.IsZero() {
			t.Errorf("%s = %+v, want ok with the digest and no date, so the next check refetches it", ref, got)
		}
	}

	// Once the limit lifts, the dates are fetched for the same digests.
	built := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	reg.createdErr = nil
	reg.created = map[string]time.Time{refs[0]: built, refs[1]: built}
	s.runCycle(context.Background(), true)
	for _, ref := range refs {
		if got, _, _ := st.GetCheck(ref); !got.RepublishedAt.Equal(built) || got.RepublishedEstimated {
			t.Errorf("%s after the limit = %v estimated=%v, want %v from the registry", ref, got.RepublishedAt, got.RepublishedEstimated, built)
		}
	}
}

func TestRunCycleCreatedDeadlineRetries(t *testing.T) {
	const ref = "nginx:latest"
	reg := &fakeReg{digests: map[string]string{ref: "sha256:d1"}}
	local := fixedLocal{containers: []inventory.Container{
		{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	// The per-ref budget runs out during the date lookup.
	s.regTimeout = 20 * time.Millisecond
	s.reg = hangOnCreated{reg}
	s.runCycle(context.Background(), false)
	got, _, _ := st.GetCheck(ref)
	if got.Status != store.StatusOK || !got.RepublishedAt.IsZero() {
		t.Errorf("got %q date=%v estimated=%v, want ok with the date unset so the next check retries",
			got.Status, got.RepublishedAt, got.RepublishedEstimated)
	}
}

// hangOnCreated blocks the date lookup until the per-ref deadline passes.
type hangOnCreated struct{ *fakeReg }

func (h hangOnCreated) Created(ctx context.Context, _ string) (time.Time, error) {
	<-ctx.Done()
	return time.Time{}, ctx.Err()
}

func TestRunCycleSkipsStoreAfterShutdown(t *testing.T) {
	const ref = "nginx:latest"
	reg := &fakeReg{digests: map[string]string{ref: "sha256:d1"}}
	local := fixedLocal{containers: []inventory.Container{
		{Image: ref, State: "running", RepoDigests: []string{"repo@sha256:local"}},
	}}
	st := openStore(t)
	s := newPipelineScheduler(t, local, reg, st)
	ctx, cancel := context.WithCancel(context.Background())
	// Shutdown lands while the registry call is in flight.
	s.reg = cancelOnDigest{fakeReg: reg, cancel: cancel}
	s.runCycle(ctx, false)
	if _, found, _ := st.GetCheck(ref); found {
		t.Error("a check finished after shutdown was stored")
	}
}

type cancelOnDigest struct {
	*fakeReg
	cancel context.CancelFunc
}

func (c cancelOnDigest) Digest(ctx context.Context, ref string) (string, error) {
	c.cancel()
	return c.fakeReg.Digest(ctx, ref)
}

func TestDedupMergesSpellings(t *testing.T) {
	st := openStore(t)
	s := newPipelineScheduler(t, emptyLocal{}, &fakeReg{}, st)
	c := func(image string) inventory.Container {
		return inventory.Container{Image: image, State: "running", RepoDigests: []string{"nginx@sha256:x"}}
	}
	pinned := inventory.Container{Image: "nginx:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", State: "running",
		RepoDigests: []string{"nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
	refs := s.dedup([]inventory.Inventory{
		{Host: "a", Containers: []inventory.Container{c("nginx")}},
		{Host: "b", Containers: []inventory.Container{c("docker.io/library/nginx:latest")}},
		{Host: "c", Containers: []inventory.Container{pinned}},
	})
	agg, ok := refs["nginx:latest"]
	if len(refs) != 1 || !ok {
		t.Fatalf("refs = %v, want one canonical nginx:latest", refs)
	}
	if len(agg.hosts) != 3 || len(agg.byHost["b"]) != 1 || !slices.Contains(agg.byHost["b"][0], "sha256:x") {
		t.Errorf("hosts=%v byHost=%v, want all three hosts with their digests", agg.hosts, agg.byHost)
	}
	if got := agg.staleHosts("sha256:x"); len(got) != 1 || got[0] != "c" {
		t.Errorf("staleHosts = %v, want [c]: the pin holds c on an older build of the tag", got)
	}
}

func TestDedupTagFilterConflict(t *testing.T) {
	st := openStore(t)
	s := newPipelineScheduler(t, emptyLocal{}, &fakeReg{}, st)
	mk := func(filter string) inventory.Container {
		c := inventory.Container{Image: "app:1.0.0", State: "running", RepoDigests: []string{"repo@sha256:x"}}
		if filter != "" {
			c.Labels = map[string]string{"dw.tags": filter}
		}
		return c
	}
	refs := s.dedup([]inventory.Inventory{{Host: "a", Containers: []inventory.Container{
		mk("zzz"), mk("aaa"), mk(""),
	}}})
	if got := refs["app:1.0.0"].tagFilter; got != "aaa" {
		t.Errorf("tagFilter = %q, want the lexicographically smallest non-empty (aaa)", got)
	}
}

// newPipelineScheduler builds a scheduler whose runCycle can be called directly with deterministic (zero) jitter.
func newPipelineScheduler(t *testing.T, local localReader, reg RegistryClient, st *store.Store) *Scheduler {
	t.Helper()
	p := NewPoller(local, nil, nil, st, quietLogger())
	s := NewScheduler(p, reg, st, quietLogger(), time.Hour, nil, nil)
	s.imgJitter = func() time.Duration { return 0 }
	s.sleep = func(context.Context, time.Duration) {}
	return s
}

func TestStaleHostsMultipleDigestsAndContainers(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	s := NewScheduler(p, &fakeReg{}, st, quietLogger(), time.Hour, nil, nil)

	run := func(name string, digests ...string) inventory.Container {
		return inventory.Container{Name: name, Image: "nginx:latest", State: "running", RepoDigests: digests}
	}
	invs := []inventory.Inventory{
		// One image under both digests: the index moved, this platform's image did not.
		{Host: "both", Containers: []inventory.Container{run("a", "nginx@sha256:old", "nginx@sha256:new")}},
		// The stale container comes first, so a last-one-wins join would hide it.
		{Host: "mixed", Containers: []inventory.Container{run("a", "nginx@sha256:old"), run("b", "nginx@sha256:new")}},
	}
	got := s.dedup(invs)["nginx:latest"].staleHosts("sha256:new")
	if !slices.Equal(got, []string{"mixed"}) {
		t.Errorf("staleHosts = %v, want [mixed]", got)
	}
}

func TestStampRepublishedRejectsFutureDate(t *testing.T) {
	ref := "nginx:latest"
	future := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -12*3600)) // year 10000 in UTC, which JSON cannot encode
	st := openStore(t)
	s := newPipelineScheduler(t, emptyLocal{}, &fakeReg{created: map[string]time.Time{ref: future}}, st)

	now := time.Now()
	res := store.CheckResult{Ref: ref, Status: store.StatusOK, RegistryDigest: "sha256:new"}
	if err := s.stampRepublished(context.Background(), ref, store.CheckResult{}, &res, now, false); err != nil {
		t.Fatal(err)
	}
	if !res.RepublishedAt.Equal(now) || !res.RepublishedEstimated {
		t.Errorf("RepublishedAt = %v estimated=%v, want the check time, estimated", res.RepublishedAt, res.RepublishedEstimated)
	}
}
