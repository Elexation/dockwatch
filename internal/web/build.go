package web

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/store"
)

// DashboardInput carries the page-level inputs beyond the raw inventories and checks.
type DashboardInput struct {
	LocalName        string    // host name of the local hub, sorted first
	Theme            string    // "light" or "dark"; dark is the default
	Layout           string    // "grouped" or "flat"
	LastCycle        time.Time // last completed check cycle
	NotificationsOff bool      // DW_NTFY_TOPIC unset
	Checking         bool
	// StaleHosts maps every unreachable agent to its last successful poll. Its
	// containers still render, from the poller's last-known inventory, so
	// presence here is what tells a reader those rows are a past snapshot.
	StaleHosts map[string]time.Time
	Unpolled   []string            // agents this hub process has not polled yet
	Agents     []store.AgentStatus // stored agent statuses; their warn flags become notices
}

// BuildDashboard maps inventories and checks into the dashboard model, mirroring
// the scheduler's watch gate exactly (running and dw.watch != false).
func BuildDashboard(invs []inventory.Inventory, checks []store.CheckResult, in DashboardInput) DashboardVM {
	byRef := make(map[string]store.CheckResult, len(checks))
	for _, ch := range checks {
		byRef[ch.Ref] = ch
	}

	var rows []RowVM
	var dockerDown []HostNoticeVM
	seen := map[string]bool{}
	var order []string
	for _, inv := range invs {
		lastSeen, stale := in.StaleHosts[inv.Host]
		if inv.Docker == inventory.DockerUnavailable {
			dockerDown = append(dockerDown, HostNoticeVM{Host: inv.Host, Stale: stale, LastSeen: lastSeen})
		}
		for _, c := range inv.Containers {
			if c.State != "running" || c.Labels["dw.watch"] == "false" {
				continue
			}
			ch, found := byRef[inventory.Ref(c.Image)] // the scheduler's key, not the raw spelling
			st := deriveState(c, ch, found)
			row := RowVM{
				Host:     inv.Host,
				Name:     c.Name,
				Image:    c.Image,
				State:    st.String(),
				Health:   c.Health,
				Checked:  ch.CheckedAt,
				Stale:    stale,
				LastSeen: lastSeen,
				rank:     st,
			}
			switch st {
			case StateUpdate:
				row.From, row.To, row.Bump = ch.Current, ch.Latest, ch.UpdateKind
			case StateRepublished:
				row.RepublishedAt = ch.RepublishedAt
				row.RepublishedEstimated = ch.RepublishedEstimated
			case StateError:
				row.Err = ch.Err
			}
			rows = append(rows, row)
			if inv.Host != "" && !seen[inv.Host] {
				seen[inv.Host] = true
				order = append(order, inv.Host)
			}
		}
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].rank != rows[j].rank {
			return rows[i].rank < rows[j].rank
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})

	var groups []GroupVM
	for _, h := range orderHosts(order, in.LocalName) {
		var hr []RowVM
		hup := 0
		for _, r := range rows {
			if r.Host != h {
				continue
			}
			hr = append(hr, r)
			if r.rank == StateUpdate {
				hup++
			}
		}
		if len(hr) == 0 {
			continue
		}
		lastSeen, stale := in.StaleHosts[h]
		groups = append(groups, GroupVM{Host: h, Count: len(hr), Updates: hup, Stale: stale, LastSeen: lastSeen, Rows: hr})
	}

	vm := DashboardVM{
		Chrome: ChromeVM{
			Active:           "dashboard",
			Theme:            in.Theme,
			Layout:           in.Layout,
			LastCycle:        in.LastCycle,
			NotificationsOff: in.NotificationsOff,
			Checking:         in.Checking,
		},
		Groups:      groups,
		FlatRows:    rows,
		DockerDown:  dockerDown,
		Unreachable: unreachableHosts(in.StaleHosts, seen, dockerDown),
		Unpolled:    in.Unpolled,
	}
	for _, a := range in.Agents {
		for _, f := range agentFlags(a) {
			vm.AgentNotices = append(vm.AgentNotices, AgentNoticeVM{Agent: a.Name, Text: f})
		}
	}
	if len(rows) == 0 {
		vm.Empty = true
		vm.Headline = "No containers found"
		vm.EmptyMsg = "Nothing is running yet on the configured hosts."
		if len(dockerDown) > 0 {
			vm.EmptyMsg = "No containers could be listed while Docker is unavailable."
		} else if len(vm.Unreachable) > 0 {
			vm.EmptyMsg = "No containers are listed while an agent is unreachable."
		} else if len(vm.Unpolled) > 0 {
			vm.EmptyMsg = "No containers are listed until the first check finishes."
		}
		return vm
	}
	counts := make(map[DisplayState]int)
	for _, r := range rows {
		counts[r.rank]++
	}
	vm.Headline, vm.HeadlineTone = headline(counts)
	vm.Fleet = fmt.Sprintf("%d %s on %d %s",
		len(rows), plural(len(rows), "container", "containers"),
		len(groups), plural(len(groups), "host", "hosts"))
	for _, t := range tallyStates {
		if n := counts[t.state]; n > 0 {
			vm.Tally = append(vm.Tally, fmt.Sprintf("%d %s", n, plural(n, t.one, t.many)))
		}
	}
	return vm
}

// unreachableHosts returns a notice for every stale host that would otherwise
// leave no trace: one with no rows (withRows) and no Docker-down notice. The
// poller's last-known inventories live in memory only, so after a hub restart
// an agent that is still down has nothing to render.
func unreachableHosts(stale map[string]time.Time, withRows map[string]bool, dockerDown []HostNoticeVM) []HostNoticeVM {
	noticed := make(map[string]bool, len(dockerDown))
	for _, d := range dockerDown {
		noticed[d.Host] = true
	}
	var out []HostNoticeVM
	for h, lastSeen := range stale {
		if !withRows[h] && !noticed[h] {
			out = append(out, HostNoticeVM{Host: h, Stale: true, LastSeen: lastSeen})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// headline names the dashboard's findings, newer tags before republished images.
// With neither, it claims everything is current only if no check failed or is
// still pending, since those prove nothing about the image.
func headline(n map[DisplayState]int) (text, tone string) {
	up, rep := n[StateUpdate], n[StateRepublished]
	switch {
	case up > 0 && rep > 0:
		return fmt.Sprintf("%d %s, %d republished", up, plural(up, "update", "updates"), rep), "upd"
	case up > 0:
		return fmt.Sprintf("%d %s available", up, plural(up, "update", "updates")), "upd"
	case rep > 0:
		return fmt.Sprintf("%d republished %s", rep, plural(rep, "image", "images")), "repub"
	case n[StateRate]+n[StateError]+n[StatePending] > 0:
		return "No updates found", ""
	}
	return "Everything checkable is up to date", ""
}

// tallyStates are the states the summary line counts, in display order; the
// headline already names updates and republished images.
var tallyStates = []struct {
	state     DisplayState
	one, many string
}{
	{StateCurrent, "up to date", "up to date"},
	{StateLocal, "local, not checkable", "local, not checkable"},
	{StateAuth, "auth required", "auth required"},
	{StateRate, "check delayed", "checks delayed"},
	{StateError, "check failed", "checks failed"},
	{StatePending, "not checked yet", "not checked yet"},
}

// BuildAgentCards maps stored agent statuses into the Settings agent cards;
// reachability resolves unreachable over not polled yet over Docker-unavailable
// over reachable. docker maps agent names to the Docker status of the last
// inventory that got through, so it says nothing about an agent that is down
// now, and an agent it lacks has not been polled by this hub process.
func BuildAgentCards(agents []store.AgentStatus, docker map[string]string) []AgentCardVM {
	var cards []AgentCardVM
	for _, a := range agents {
		dockerStatus, polled := docker[a.Name]
		card := AgentCardVM{
			Name:         a.Name,
			LastSuccess:  a.LastSuccess,
			CertNotAfter: a.CertNotAfter,
			Flags:        agentFlags(a),
		}
		switch {
		case !a.LastOK:
			card.ReachClass, card.ReachLabel = "down", "unreachable"
		case !polled:
			card.ReachClass, card.ReachLabel = "wait", "not polled yet"
		case dockerStatus == inventory.DockerUnavailable:
			card.ReachClass, card.ReachLabel = "nodocker", "Docker unavailable"
		default:
			card.ReachClass, card.ReachLabel = "ok", "reachable"
		}
		cards = append(cards, card)
	}
	return cards
}

// agentFlags returns the warn-flag texts for one agent; nil if none apply.
func agentFlags(a store.AgentStatus) []string {
	var flags []string
	switch {
	case a.LastWireV > inventory.WireVersion:
		flags = append(flags,
			fmt.Sprintf("Update hub: agent is newer (agent v%d, hub v%d).", a.LastWireV, inventory.WireVersion))
	case a.LastWireV != 0 && a.LastWireV < inventory.WireVersion:
		flags = append(flags,
			fmt.Sprintf("Update agent: agent is older (agent v%d, hub v%d).", a.LastWireV, inventory.WireVersion))
	}
	if a.BundleStaged {
		flags = append(flags,
			"Renewed bundle not yet installed. Agent still serving the previous certificate.")
	}
	return flags
}

// orderHosts returns the seen hosts with the local host first, the rest in first-seen order.
func orderHosts(seen []string, local string) []string {
	out := make([]string, 0, len(seen))
	for _, h := range seen {
		if h == local {
			out = append(out, h)
			break
		}
	}
	for _, h := range seen {
		if h != local {
			out = append(out, h)
		}
	}
	return out
}

// relativeTime renders t as a short "5m ago" string; a zero time yields "" for the caller's placeholder.
func relativeTime(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

// runningIndexDigests returns the index digests the container's image holds for
// ref (every matching repo_digests entry, else the first). Duplicated from
// internal/hub to stay off its deps.
func runningIndexDigests(c inventory.Container, ref string) []string {
	want := bareRepo(ref)
	var first, matched []string
	for _, rd := range c.RepoDigests {
		at := strings.IndexByte(rd, '@')
		if at < 0 {
			continue
		}
		repo, dig := rd[:at], rd[at+1:]
		if first == nil {
			first = []string{dig}
		}
		if bareRepo(repo) == want {
			matched = append(matched, dig)
		}
	}
	if matched != nil {
		return matched
	}
	return first
}

// bareRepo reduces a reference to its bare repository path (no host, tag, digest,
// or leading library/, Docker Hub's implied namespace). Duplicated from internal/hub.
func bareRepo(s string) string {
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		if j := strings.IndexByte(s[i+1:], ':'); j >= 0 {
			s = s[:i+1+j]
		}
	} else if j := strings.IndexByte(s, ':'); j >= 0 {
		s = s[:j]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		if host := s[:i]; strings.ContainsAny(host, ".:") || host == "localhost" {
			s = s[i+1:]
		}
	}
	return strings.TrimPrefix(s, "library/")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
