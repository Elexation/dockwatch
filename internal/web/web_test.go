package web

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/store"
)

var bannedGlyphs = []string{string(rune(0x2014)), string(rune(0x2013)), string(rune(0x00a7))}

func assertNoBannedGlyph(t *testing.T, label, s string) {
	t.Helper()
	for _, g := range bannedGlyphs {
		if strings.Contains(s, g) {
			t.Errorf("%s contains banned glyph %q", label, g)
		}
	}
}

func assertContains(t *testing.T, label, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Errorf("%s: missing %q", label, n)
		}
	}
}

func TestDeriveState(t *testing.T) {
	cases := []struct {
		name  string
		c     inventory.Container
		ch    store.CheckResult
		found bool
		want  DisplayState
	}{
		{"local", local("x", "x:dev", ""), store.CheckResult{Kind: "LOCAL", CheckedAt: fixedNow}, true, StateLocal},
		{"pending-missing", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{}, false, StatePending},
		{"pending-zerotime", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{Kind: "SEMVER"}, true, StatePending},
		{"auth", running("x", "ns/x:1", "ns/x@sha256:a", ""), store.CheckResult{Ref: "ns/x:1", Kind: "SEMVER", Status: store.StatusAuthRequired, CheckedAt: fixedNow}, true, StateAuth},
		{"auth-bare-name-is-local", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{Ref: "x:1", Kind: "DIGEST", Status: store.StatusAuthRequired, CheckedAt: fixedNow}, true, StateLocal},
		{"rate", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{Kind: "DIGEST", Status: store.StatusRateLimited, CheckedAt: fixedNow}, true, StateRate},
		{"update", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{Kind: "SEMVER", Latest: "2", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateUpdate},
		{"current-semver", running("x", "x:1", "x@sha256:a", ""), store.CheckResult{Kind: "SEMVER", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateCurrent},
		{"republished", running("x", "x:stable", "x@sha256:old", ""), store.CheckResult{Ref: "x:stable", Kind: "DIGEST", RegistryDigest: "sha256:new", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateRepublished},
		{"current-digest", running("x", "x:stable", "x@sha256:new", ""), store.CheckResult{Ref: "x:stable", Kind: "DIGEST", RegistryDigest: "sha256:new", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateCurrent},
		{"semver-republished", running("x", "x:1.2.3", "x@sha256:old", ""), store.CheckResult{Ref: "x:1.2.3", Kind: "SEMVER", RegistryDigest: "sha256:new", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateRepublished},
		{"semver-update-beats-republish", running("x", "x:1.2.3", "x@sha256:old", ""), store.CheckResult{Ref: "x:1.2.3", Kind: "SEMVER", Latest: "1.3.0", RegistryDigest: "sha256:new", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateUpdate},
		{"semver-current-same-digest", running("x", "x:1.2.3", "x@sha256:idx", ""), store.CheckResult{Ref: "x:1.2.3", Kind: "SEMVER", RegistryDigest: "sha256:idx", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateCurrent},
		{"local-beats-checked", local("x", "x:dev", ""), store.CheckResult{Kind: "LOCAL", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateLocal},
		{"error", running("x", "x:1.2.3", "x@sha256:a", ""), store.CheckResult{Kind: "SEMVER", Status: store.StatusError, Err: "invalid dw.tags regex", CheckedAt: fixedNow}, true, StateError},
		// A host with no repo digest is unknown to the notifier's join too: neither republished nor current.
		{"no-running-digest-is-local", local("x", "x:stable", ""), store.CheckResult{Ref: "x:stable", Kind: "DIGEST", RegistryDigest: "sha256:new", Status: store.StatusOK, CheckedAt: fixedNow}, true, StateLocal},
	}
	for _, tc := range cases {
		if got := deriveState(tc.c, tc.ch, tc.found); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBuildDashboardGroupsAndSort(t *testing.T) {
	invs, checks, in := sampleDashboard()
	vm := BuildDashboard(invs, checks, in)

	if vm.Empty {
		t.Fatal("dashboard unexpectedly empty")
	}
	if got := len(vm.FlatRows); got != 13 {
		t.Errorf("watch gate: got %d rows, want 13 (ignored + stopped excluded)", got)
	}
	wantHosts := []string{"home", "server", "pi4"}
	if got := hostNames(vm.Groups); !equal(got, wantHosts) {
		t.Errorf("group order: got %v, want %v", got, wantHosts)
	}
	if vm.Headline != "3 updates, 2 republished" || vm.HeadlineTone != "upd" {
		t.Errorf("headline: got %q (tone %q), want %q (tone upd)", vm.Headline, vm.HeadlineTone, "3 updates, 2 republished")
	}
	if vm.Fleet != "13 containers on 3 hosts" {
		t.Errorf("fleet: got %q", vm.Fleet)
	}
	wantTally := []string{"4 up to date", "1 local, not checkable", "1 auth required", "1 check delayed", "1 not checked yet"}
	if !equal(vm.Tally, wantTally) {
		t.Errorf("tally: got %q, want %q", vm.Tally, wantTally)
	}

	home := vm.Groups[0]
	if home.Count != 4 || home.Updates != 1 {
		t.Errorf("home group: count=%d updates=%d, want 4/1", home.Count, home.Updates)
	}
	if got := rowNames(home.Rows); !equal(got, []string{"gitea", "nginx-edge", "vaultwarden", "backups"}) {
		t.Errorf("home row order: got %v", got)
	}

	server := vm.Groups[1]
	if got := rowNames(server.Rows); !equal(got, []string{"postgres", "traefik", "jellyfin", "uptime-kuma", "nginx-cache", "redis"}) {
		t.Errorf("server row order: got %v", got)
	}
}

func TestBuildDashboardMarksStaleHost(t *testing.T) {
	invs, checks, in := sampleDashboard()
	vm := BuildDashboard(invs, checks, in)

	pi4 := vm.Groups[2]
	if pi4.Host != "pi4" {
		t.Fatalf("groups[2] = %q, want pi4", pi4.Host)
	}
	if !pi4.Stale || !pi4.LastSeen.Equal(ago(9*time.Hour)) {
		t.Errorf("pi4 group: stale=%v lastSeen=%v, want stale with the agent's last success", pi4.Stale, pi4.LastSeen)
	}
	for _, r := range pi4.Rows {
		if !r.Stale || !r.LastSeen.Equal(ago(9*time.Hour)) {
			t.Errorf("pi4 row %q: stale=%v lastSeen=%v, want stale with the host's last success", r.Name, r.Stale, r.LastSeen)
		}
	}
	for _, g := range vm.Groups[:2] {
		if g.Stale {
			t.Errorf("group %q marked stale; only unreachable hosts are", g.Host)
		}
	}
	// The pi4 rows share no ref with a reachable host here, but the split is what
	// matters: staleness comes from the host, never from the per-ref check.
	if gitea := findRow(vm.FlatRows, "gitea"); gitea == nil || gitea.Stale {
		t.Errorf("reachable host row: got %+v, want not stale", gitea)
	}
}

func TestBuildDashboardStress(t *testing.T) {
	invs, checks, in := stressDashboard()
	vm := BuildDashboard(invs, checks, in)
	if got := len(vm.FlatRows); got != 55 {
		t.Errorf("stress rows = %d, want 55", got)
	}
	if vm.Headline != "14 updates, 6 republished" {
		t.Errorf("headline: got %q, want %q", vm.Headline, "14 updates, 6 republished")
	}
	wg := findRow(vm.FlatRows, "wg-easy")
	if wg == nil || wg.State != "republished" {
		t.Fatalf("wg-easy (SEMVER pinned-tag republish): got %+v, want republished", wg)
	}
	if wg.RepublishedAt.IsZero() {
		t.Error("wg-easy republished date missing")
	}
	if wg.RepublishedEstimated {
		t.Error("wg-easy date should be the registry's, not estimated")
	}
	sc := findRow(vm.FlatRows, "scrutiny")
	if sc == nil || !sc.RepublishedEstimated {
		t.Fatalf("scrutiny should carry an estimated republish date, got %+v", sc)
	}
}

func TestHeadline(t *testing.T) {
	cases := []struct {
		name string
		n    map[DisplayState]int
		text string
		tone string
	}{
		{"both", map[DisplayState]int{StateUpdate: 1, StateRepublished: 1, StateCurrent: 5}, "1 update, 1 republished", "upd"},
		{"both-plural", map[DisplayState]int{StateUpdate: 2, StateRepublished: 3}, "2 updates, 3 republished", "upd"},
		{"updates", map[DisplayState]int{StateUpdate: 1, StateError: 2}, "1 update available", "upd"},
		{"updates-plural", map[DisplayState]int{StateUpdate: 4}, "4 updates available", "upd"},
		{"republished", map[DisplayState]int{StateRepublished: 1, StateCurrent: 3}, "1 republished image", "repub"},
		{"republished-plural", map[DisplayState]int{StateRepublished: 2}, "2 republished images", "repub"},
		{"all-clear", map[DisplayState]int{StateCurrent: 25, StateLocal: 10, StateAuth: 1}, "Everything checkable is up to date", ""},
		{"rate-unproven", map[DisplayState]int{StateCurrent: 3, StateRate: 1}, "No updates found", ""},
		{"error-unproven", map[DisplayState]int{StateCurrent: 3, StateError: 1}, "No updates found", ""},
		{"pending-unproven", map[DisplayState]int{StatePending: 2}, "No updates found", ""},
	}
	for _, tc := range cases {
		text, tone := headline(tc.n)
		if text != tc.text || tone != tc.tone {
			t.Errorf("%s: got %q (tone %q), want %q (tone %q)", tc.name, text, tone, tc.text, tc.tone)
		}
	}
}

func TestRenderHeadline(t *testing.T) {
	invs := []inventory.Inventory{{V: 1, Host: "home", Docker: inventory.DockerOK, Containers: []inventory.Container{
		running("app", "team/app:stable", "team/app@sha256:old", ""),
		running("db", "team/db:1.0", "team/db@sha256:d1", "healthy"),
	}}}
	checks := []store.CheckResult{digest("team/app:stable", "sha256:new"), semverCurrent("team/db:1.0", "1.0")}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, BuildDashboard(invs, checks, DashboardInput{LastCycle: ago(time.Minute)})); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "headline", buf.String(),
		`<h1 class="dw-headline"><span class="idle repub">1 republished image</span><span class="busy">Checking…</span></h1>`,
		`<p class="dw-sum">2 containers on 1 host<span class="dw-tally"> · 1 up to date</span><span class="dw-cyclemob"> · checked 1m ago</span></p>`)
}

func TestRepublishedSplit(t *testing.T) {
	invs, checks, in := sampleDashboard()
	vm := BuildDashboard(invs, checks, in)
	edge := findRow(vm.FlatRows, "nginx-edge")
	cache := findRow(vm.FlatRows, "nginx-cache")
	if edge == nil || cache == nil {
		t.Fatal("nginx rows missing")
	}
	if edge.State != "republished" {
		t.Errorf("nginx-edge (running old digest): got %q, want republished", edge.State)
	}
	if cache.State != "current" {
		t.Errorf("nginx-cache (running new digest): got %q, want current", cache.State)
	}
}

func TestBuildDashboardJoinsPinnedTag(t *testing.T) {
	const pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	invs := []inventory.Inventory{{
		V: 1, Host: "home", Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			running("tunnel", "cloudflare/cloudflared:2026.10.3@"+pin, "cloudflare/cloudflared@"+pin, ""),
		},
	}}
	check := func(registryDigest string) []store.CheckResult {
		return []store.CheckResult{{Ref: "cloudflare/cloudflared:2026.10.3", Kind: "SEMVER", RegistryDigest: registryDigest, Status: store.StatusOK, CheckedAt: fixedNow}}
	}
	if row := findRow(BuildDashboard(invs, check(pin), DashboardInput{}).FlatRows, "tunnel"); row == nil || row.State != "current" {
		t.Errorf("pin matching its tag: got %+v, want current (pending means the row missed the tag's check)", row)
	}
	if row := findRow(BuildDashboard(invs, check("sha256:newer"), DashboardInput{}).FlatRows, "tunnel"); row == nil || row.State != "republished" {
		t.Errorf("tag moved past the pin: got %+v, want republished", row)
	}
}

func TestShortDigest(t *testing.T) {
	const pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct{ in, want string }{
		{"cloudflare/cloudflared:2026.10.3@" + pin, "cloudflare/cloudflared:2026.10.3@sha256:0123456789ab"},
		{"cloudflare/cloudflared@" + pin, "cloudflare/cloudflared@sha256:0123456789ab"},
		{"nginx:stable", "nginx:stable"},
		{"registry.lan:5000/app:1.0", "registry.lan:5000/app:1.0"},
		{"x@sha256:abc", "x@sha256:abc"},
	}
	for _, c := range cases {
		if got := shortDigest(c.in); got != c.want {
			t.Errorf("shortDigest(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRenderShortensPinnedDigest(t *testing.T) {
	const pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const image = "cloudflare/cloudflared:2026.10.3@" + pin
	invs := []inventory.Inventory{{V: 1, Host: "home", Docker: inventory.DockerOK, Containers: []inventory.Container{
		running("tunnel", image, "cloudflare/cloudflared@"+pin, ""),
	}}}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, BuildDashboard(invs, nil, DashboardInput{})); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "dashboard", out, `title="`+image+`"`, `sha256:<wbr>0123456789ab</div>`)
	if strings.Count(out, pin) != strings.Count(out, `title="`+image+`"`) {
		t.Error("full digest rendered outside the tooltip")
	}
}

func TestRenderRowParts(t *testing.T) {
	r := testRenderer()
	invs, checks, in := sampleDashboard()
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(invs, checks, in)); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "dashboard", out,
		`class="dw-dot dw-mdot healthy" title="healthy"><span class="dw-vh">healthy</span>`,
		`class="dw-dot dw-mdot unhealthy"`,
		`<div class="dw-cname">pihole <span class="dw-health unhealthy" aria-hidden="true">unhealthy</span></div>`,
		`<div class="dw-cname">my-dashboard <span class="dw-health starting" aria-hidden="true">starting</span></div>`,
		`<div class="dw-cname">backups</div>`,
		`class="dw-dot dw-mdot none" title="no healthcheck"><span class="dw-vh">no healthcheck</span>`,
		`class="dw-btnprimary dw-check dw-checkmob"`)
	if strings.Contains(out, "dw-cell-health") {
		t.Error("removed health column still renders")
	}
	if n := strings.Count(out, "data-dw-check"); n != 2 {
		t.Errorf("dashboard has %d check buttons, want 2 (header and mobile status row)", n)
	}

	// A healthy row on a live host has nothing for the mobile foot line.
	quiet := []inventory.Inventory{{V: 1, Host: "home", Docker: inventory.DockerOK, Containers: []inventory.Container{
		running("app", "team/app:1.2.3", "team/app@sha256:a", "healthy"),
	}}}
	buf.Reset()
	if err := r.RenderDashboard(&buf, BuildDashboard(quiet, nil, DashboardInput{})); err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(buf.String(), "dw-mobilefoot") {
		t.Error("healthy live row rendered an empty mobile foot")
	}
}

func TestRenderSettings(t *testing.T) {
	var buf bytes.Buffer
	if err := testRenderer().RenderSettings(&buf, settingsClean()); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "settings", out,
		"<h1>Settings</h1>",
		"Changing it signs out every other browser.",
		`class="on" aria-pressed="true" data-dw-themeset="dark"`,
		`class="" aria-pressed="false" data-dw-themeset="light"`,
		"Remote hosts this hub polls. home runs the hub itself, so it isn't listed. Defined in config.",
		"reachable", "unreachable", "Docker unavailable",
		"expires 2026-08-19", "Last successful poll",
		"Update hub: agent is newer (agent v2, hub v1).",
		"Renewed bundle not yet installed. Agent still serving the previous certificate.",
		"Ends the session in this browser.",
		`<button class="dw-btnghost dw-btnline" type="submit">Sign out</button>`)
	if n := strings.Count(out, `action="/logout"`); n != 1 {
		t.Errorf("settings has %d sign-out forms, want 1 (the header no longer carries one)", n)
	}
	if strings.Contains(out, "No agents configured") {
		t.Error("settings with agents rendered the empty state")
	}
	assertNoBannedGlyph(t, "settings", out)
}

func TestRenderSettingsNoAgents(t *testing.T) {
	vm := settingsClean()
	vm.Agents = nil
	var buf bytes.Buffer
	if err := testRenderer().RenderSettings(&buf, vm); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "settings without agents", buf.String(),
		"No agents configured. DockWatch is watching this host only.")
	assertNoBannedGlyph(t, "settings without agents", buf.String())
}

func TestBareNameAuthRendersLocal(t *testing.T) {
	invs := []inventory.Inventory{{
		V: 1, Host: "home", Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			running("dockwatch", "dockwatch", "dockwatch@sha256:self", "healthy"),
			running("plex", "plexinc/pms:1.40", "plexinc/pms@sha256:x1", ""),
		},
	}}
	checks := []store.CheckResult{
		status("dockwatch:latest", "DIGEST", store.StatusAuthRequired), // the scheduler's canonical key
		status("plexinc/pms:1.40", "SEMVER", store.StatusAuthRequired),
	}
	vm := BuildDashboard(invs, checks, DashboardInput{})
	dw := findRow(vm.FlatRows, "dockwatch")
	if dw == nil || dw.State != "local" {
		t.Errorf("bare-name auth ref: got %+v, want state local", dw)
	}
	plex := findRow(vm.FlatRows, "plex")
	if plex == nil || plex.State != "auth" {
		t.Errorf("namespaced auth ref: got %+v, want state auth", plex)
	}
}

func TestBuildAgentCards(t *testing.T) {
	agents, docker := sampleAgents()
	cards := BuildAgentCards(agents, docker)
	if len(cards) != len(agents) {
		t.Fatalf("got %d cards, want %d", len(cards), len(agents))
	}
	byName := map[string]AgentCardVM{}
	for _, c := range cards {
		byName[c.Name] = c
	}
	if byName["server"].ReachClass != "ok" {
		t.Errorf("server reach: got %q", byName["server"].ReachClass)
	}
	if byName["pi4"].ReachClass != "down" {
		t.Errorf("pi4 reach: got %q", byName["pi4"].ReachClass)
	}
	if byName["nas"].ReachClass != "nodocker" {
		t.Errorf("nas reach: got %q", byName["nas"].ReachClass)
	}
	if len(byName["server"].Flags) != 1 || !strings.Contains(byName["server"].Flags[0], "agent is newer") {
		t.Errorf("server flags: %v", byName["server"].Flags)
	}
	if len(byName["backup"].Flags) != 1 || !strings.Contains(byName["backup"].Flags[0], "Renewed bundle not yet installed") {
		t.Errorf("backup flags: %v", byName["backup"].Flags)
	}
	if len(byName["pi4"].Flags) != 0 {
		t.Errorf("pi4 flags: %v", byName["pi4"].Flags)
	}
}

func TestBuildAgentCardsDownOutranksStaleDockerStatus(t *testing.T) {
	// The Docker status is from the last inventory that got through, before the host went down.
	cards := BuildAgentCards([]store.AgentStatus{{Name: "nas", LastOK: false}},
		map[string]string{"nas": inventory.DockerUnavailable})
	if got := cards[0].ReachClass; got != "down" {
		t.Errorf("reach = %q, want down", got)
	}
}

func TestBuildAgentCardsFlagsOlderAgent(t *testing.T) {
	cards := BuildAgentCards([]store.AgentStatus{{Name: "old", LastOK: true, LastWireV: inventory.WireVersion - 1}}, nil)
	older := inventory.WireVersion - 1
	flags := cards[0].Flags
	if older > 0 && (len(flags) != 1 || !strings.Contains(flags[0], "agent is older")) {
		t.Errorf("flags = %v, want the older-agent flag", flags)
	}
	if older == 0 && len(flags) != 0 {
		t.Errorf("flags = %v, want none: wire version 0 means never polled", flags)
	}
}

func TestBuildDashboardNamesDockerDownHost(t *testing.T) {
	invs := []inventory.Inventory{
		{V: 1, Host: "local", Docker: inventory.DockerUnavailable},
		{V: 1, Host: "pi4", Docker: inventory.DockerUnavailable},
	}
	in := DashboardInput{LocalName: "local", StaleHosts: map[string]time.Time{"pi4": fixedNow}}
	vm := BuildDashboard(invs, nil, in)
	// pi4 has no rows, so no group or stale marker: without its notice it would vanish.
	want := []HostNoticeVM{{Host: "local"}, {Host: "pi4", Stale: true, LastSeen: fixedNow}}
	if len(vm.DockerDown) != len(want) || vm.DockerDown[0] != want[0] || vm.DockerDown[1] != want[1] {
		t.Errorf("DockerDown = %+v, want %+v", vm.DockerDown, want)
	}
	if !vm.Empty || !strings.Contains(vm.EmptyMsg, "Docker is unavailable") {
		t.Errorf("empty=%v msg=%q, want the Docker explanation", vm.Empty, vm.EmptyMsg)
	}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, vm); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "dashboard", buf.String(), "Docker unavailable on local.", "pi4 is unreachable.")
	assertNoBannedGlyph(t, "dashboard", buf.String())
}

func TestBuildDashboardNamesUnreachableHostWithoutRows(t *testing.T) {
	invs := []inventory.Inventory{
		{V: 1, Host: "local", Docker: inventory.DockerOK, Containers: []inventory.Container{
			running("app", "team/app:1.2.3", "team/app@sha256:a", ""),
		}},
		{V: 1, Host: "pi4", Docker: inventory.DockerOK, Containers: []inventory.Container{
			running("db", "team/db:1.0.0", "team/db@sha256:b", ""),
		}},
		{V: 1, Host: "nas", Docker: inventory.DockerUnavailable},
	}
	// "server" has no inventory at all: the hub restarted while it was down.
	in := DashboardInput{LocalName: "local", StaleHosts: map[string]time.Time{
		"server": fixedNow, "pi4": fixedNow, "nas": fixedNow, "attic": {},
	}}
	vm := BuildDashboard(invs, nil, in)
	// pi4 keeps its stale rows and nas its Docker notice; only the traceless ones are named.
	want := []HostNoticeVM{{Host: "attic", Stale: true}, {Host: "server", Stale: true, LastSeen: fixedNow}}
	if len(vm.Unreachable) != len(want) || vm.Unreachable[0] != want[0] || vm.Unreachable[1] != want[1] {
		t.Errorf("Unreachable = %+v, want %+v", vm.Unreachable, want)
	}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, vm); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "dashboard", buf.String(),
		"<b>attic is unreachable.</b> None of its containers are listed.",
		"<b>server is unreachable.</b> None of its containers are listed; it was last seen")
	assertNoBannedGlyph(t, "dashboard", buf.String())

	// With no rows at all, the empty message must not claim nothing is running.
	empty := BuildDashboard(nil, nil, in)
	if !empty.Empty || !strings.Contains(empty.EmptyMsg, "an agent is unreachable") {
		t.Errorf("empty=%v msg=%q, want the unreachable-agent explanation", empty.Empty, empty.EmptyMsg)
	}
}

func TestRenderCheckFailedCell(t *testing.T) {
	invs := []inventory.Inventory{{V: 1, Host: "home", Docker: inventory.DockerOK, Containers: []inventory.Container{
		running("app", "team/app:1.2.3", "team/app@sha256:a", ""),
	}}}
	checks := []store.CheckResult{{Ref: "team/app:1.2.3", Kind: "SEMVER", Status: store.StatusError, Err: "invalid dw.tags regex", CheckedAt: fixedNow}}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, BuildDashboard(invs, checks, DashboardInput{})); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "dashboard", buf.String(), `data-state="error"`, `title="invalid dw.tags regex">check failed`)
}

func TestBuildDashboardAgentNotices(t *testing.T) {
	invs, checks, in := sampleDashboard()
	vm := BuildDashboard(invs, checks, in)
	want := []AgentNoticeVM{
		{Agent: "server", Text: "Update hub: agent is newer (agent v2, hub v1)."},
		{Agent: "backup", Text: "Renewed bundle not yet installed. Agent still serving the previous certificate."},
	}
	if len(vm.AgentNotices) != len(want) || vm.AgentNotices[0] != want[0] || vm.AgentNotices[1] != want[1] {
		t.Errorf("AgentNotices = %+v, want %+v", vm.AgentNotices, want)
	}
	// Notices come from agent state, not rows, so an empty fleet keeps them.
	if got := BuildDashboard(nil, nil, in); len(got.AgentNotices) != len(want) {
		t.Errorf("empty dashboard AgentNotices = %+v, want %d", got.AgentNotices, len(want))
	}
	var buf bytes.Buffer
	if err := testRenderer().RenderDashboard(&buf, vm); err != nil {
		t.Fatalf("render: %v", err)
	}
	assertContains(t, "dashboard", buf.String(),
		"<b>Agent server.</b> Update hub: agent is newer (agent v2, hub v1).",
		"<b>Agent backup.</b> Renewed bundle not yet installed.")
}

func TestRenderDashboard(t *testing.T) {
	r := testRenderer()
	invs, checks, in := sampleDashboard()
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(invs, checks, in)); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "dashboard", out,
		"DockWatch", "gitea/<wbr>gitea", "1.25.0", "republished 3d ago",
		"republished · detected 1d ago",
		"up to date", "local, not checkable", "auth required, not checkable",
		"check delayed (rate limited)", "not checked yet",
		`<span class="idle upd">3 updates, 2 republished</span>`,
		"13 containers on 3 hosts",
		`data-theme="dark"`,
		"Notifications disabled.", "<wbr>")
	if strings.Contains(out, "ignored:1.0") || strings.Contains(out, "stopped:1.0") {
		t.Error("watch-gated container leaked into render")
	}
	// Theme and Sign out live on Settings now, and the Agents page is gone.
	for _, gone := range []string{"data-dw-theme ", `action="/logout"`, `href="/agents"`} {
		if strings.Contains(out, gone) {
			t.Errorf("dashboard header still renders %q", gone)
		}
	}
	if strings.Contains(out, "data-checking") {
		t.Error("idle dashboard stamped the busy-swap attribute")
	}
	assertNoBannedGlyph(t, "dashboard", out)
}

func TestRenderDashboardChecking(t *testing.T) {
	r := testRenderer()
	invs, checks, in := sampleDashboard()
	in.Checking = true
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(invs, checks, in)); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "checking dashboard", out,
		"data-checking", "running…", `<span class="busy">Checking…</span></h1>`, "dw-spin", "data-dw-checking", " disabled")
	assertNoBannedGlyph(t, "checking dashboard", out)
}

func TestRenderDashboardStaleHost(t *testing.T) {
	r := testRenderer()
	invs, checks, in := sampleDashboard()
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(invs, checks, in)); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "stale host", out,
		"unreachable "+string(rune(0x00b7))+" last seen 9h ago",
		`aria-label="Host pi4, unreachable"`,
		`class="dw-row stale"`,
		`class="dw-row flat stale"`,
		`class="dw-host mono stale" title="Host unreachable"`,
		// the row time is the host's last-seen stamp, not the ref's CheckedAt
		`<span class="dw-time dw-cell-time">9h ago</span>`,
		`<span class="dw-time">last seen 9h ago</span>`)
	if strings.Contains(out, `aria-label="Host home, unreachable"`) {
		t.Error("reachable host rendered as unreachable")
	}
	assertNoBannedGlyph(t, "stale host", out)
}

func TestRenderDashboardStateHooks(t *testing.T) {
	r := testRenderer()
	invs, checks, in := sampleDashboard()
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(invs, checks, in)); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "state hooks", out,
		`data-state="update"`, `data-state="republished"`, `role="group" aria-label="List view" data-dw-seg`)
	for _, gone := range []string{"data-dw-host", "data-dw-status", "data-dw-noresults", "dw-select"} {
		if strings.Contains(out, gone) {
			t.Errorf("removed filter control still renders %q", gone)
		}
	}
	if strings.Contains(out, "data-dw-checking") {
		t.Error("idle dashboard rendered the checking button state")
	}
}

func TestRenderDashboardEmpty(t *testing.T) {
	r := testRenderer()
	var buf bytes.Buffer
	if err := r.RenderDashboard(&buf, BuildDashboard(nil, nil, DashboardInput{Theme: "dark", Layout: "grouped"})); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	assertContains(t, "empty dashboard", out,
		`<span class="idle">No containers found</span>`, "Nothing is running yet on the configured hosts.",
		`class="dw-btnprimary dw-check dw-checkmob"`)
	if strings.Contains(out, "data-dw-seg") {
		t.Error("empty dashboard rendered the View toggle")
	}
	assertNoBannedGlyph(t, "empty dashboard", out)
}

func TestRenderSetup(t *testing.T) {
	r := testRenderer()
	var clean, errs bytes.Buffer
	if err := r.RenderSetup(&clean, setupClean()); err != nil {
		t.Fatalf("render clean: %v", err)
	}
	assertContains(t, "setup", clean.String(),
		"Create account", "First-run setup, create the admin account for this install.",
		"This screen only appears once, while no account exists yet.",
		`autocomplete="new-password"`)
	assertNoBannedGlyph(t, "setup", clean.String())

	if err := r.RenderSetup(&errs, setupErrors()); err != nil {
		t.Fatalf("render errors: %v", err)
	}
	assertContains(t, "setup errors", errs.String(),
		"Username is required.", "Passwords don&#39;t match.", `aria-invalid="true"`)
	assertNoBannedGlyph(t, "setup errors", errs.String())
}

func TestRenderLogin(t *testing.T) {
	r := testRenderer()
	var clean, banner bytes.Buffer
	if err := r.RenderLogin(&clean, loginClean()); err != nil {
		t.Fatalf("render clean: %v", err)
	}
	assertContains(t, "login", clean.String(),
		"Sign in", "Sign in to your DockWatch instance.", `autocomplete="current-password"`)
	assertNoBannedGlyph(t, "login", clean.String())

	if err := r.RenderLogin(&banner, loginBanner()); err != nil {
		t.Fatalf("render banner: %v", err)
	}
	assertContains(t, "login banner", banner.String(),
		"Incorrect username or password", `role="alert"`)
	assertNoBannedGlyph(t, "login banner", banner.String())
}

func TestStaticAssetsNoBannedGlyph(t *testing.T) {
	sub, err := StaticFS()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dw-harbor.css", "app.js"} {
		b, err := fs.ReadFile(sub, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		assertNoBannedGlyph(t, name, string(b))
	}
}

func TestRelativeTime(t *testing.T) {
	base := fixedNow
	cases := []struct {
		t    time.Time
		want string
	}{
		{time.Time{}, ""},
		{base.Add(-30 * time.Second), "just now"},
		{base.Add(-5 * time.Minute), "5m ago"},
		{base.Add(-2 * time.Hour), "2h ago"},
		{base.Add(-3 * 24 * time.Hour), "3d ago"},
	}
	for _, tc := range cases {
		if got := relativeTime(base, tc.t); got != tc.want {
			t.Errorf("relativeTime(%v): got %q, want %q", tc.t, got, tc.want)
		}
	}
}

// --- helpers ---

func hostNames(gs []GroupVM) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.Host
	}
	return out
}

func rowNames(rs []RowVM) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Name
	}
	return out
}

func findRow(rs []RowVM, name string) *RowVM {
	for i := range rs {
		if rs[i].Name == name {
			return &rs[i]
		}
	}
	return nil
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDeriveStateAnyDigestIsCurrent(t *testing.T) {
	ch := store.CheckResult{Ref: "nginx:latest", Kind: "DIGEST", Status: store.StatusOK, RegistryDigest: "sha256:new", CheckedAt: fixedNow}
	c := running("nginx", "nginx:latest", "nginx@sha256:old", "")
	if got := deriveState(c, ch, true); got != StateRepublished {
		t.Errorf("old digest only: %v, want republished", got)
	}
	c.RepoDigests = append(c.RepoDigests, "nginx@sha256:new")
	if got := deriveState(c, ch, true); got != StateCurrent {
		t.Errorf("old and new digests: %v, want current; pulling again would never clear it", got)
	}
}

func TestRenderDashboardUnpolledAgent(t *testing.T) {
	vm := BuildDashboard(nil, nil, DashboardInput{Unpolled: []string{"nas"}})
	var b strings.Builder
	if err := testRenderer().RenderDashboard(&b, vm); err != nil {
		t.Fatal(err)
	}
	assertContains(t, "dashboard", b.String(), "nas has not been polled yet", "until the first check finishes")
}

func TestBuildAgentCardsNotPolledYet(t *testing.T) {
	cards := BuildAgentCards([]store.AgentStatus{{Name: "nas", LastOK: true}}, nil)
	if got := cards[0].ReachClass; got != "wait" {
		t.Errorf("reach = %q, want wait: the stored status predates this hub process", got)
	}
}
