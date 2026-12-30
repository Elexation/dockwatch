package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/pki"
	"github.com/elexation/dockwatch/internal/store"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// emptyLocal is a localReader yielding a usable, container-free inventory.
type emptyLocal struct{}

func (emptyLocal) Read(context.Context) (inventory.Inventory, error) {
	return inventory.Inventory{V: inventory.WireVersion, Host: "local", Docker: inventory.DockerOK, Containers: []inventory.Container{}}, nil
}

// wedgedLocal stands in for a Docker daemon that accepts on the socket and then
// never answers; the client sets no request timeout of its own.
type wedgedLocal struct{}

func (wedgedLocal) Read(ctx context.Context) (inventory.Inventory, error) {
	<-ctx.Done()
	return inventory.Inventory{V: inventory.WireVersion, Host: "local", Docker: inventory.DockerUnavailable}, ctx.Err()
}

// mtlsAgent starts an mTLS test server + a hub client that trusts it; SAN is 127.0.0.1 so the loopback URL verifies.
func mtlsAgent(t *testing.T, handler http.Handler) (url string, client *http.Client) {
	t.Helper()
	now := time.Now()
	ca, err := pki.MintCA(now)
	if err != nil {
		t.Fatal(err)
	}
	hubLeaf, err := ca.MintHubClient(now)
	if err != nil {
		t.Fatal(err)
	}
	agentLeaf, err := ca.MintAgentServer(now, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{agentLeaf.Cert.Raw}, PrivateKey: agentLeaf.Key}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	hubCert := tls.Certificate{Certificate: [][]byte{hubLeaf.Cert.Raw}, PrivateKey: hubLeaf.Key}
	return ts.URL, NewClient(hubCert, pool)
}

func inventoryHandler(inv inventory.Inventory) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/inventory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(inv)
	})
	return mux
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestGatherAgentOverridesHost(t *testing.T) {
	agentInv := inventory.Inventory{
		V:      inventory.WireVersion,
		Host:   "raspberrypi", // the agent's own hostname; the hub must override it
		Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			{Name: "gitea", Image: "gitea/gitea:1.24.3", State: "running"},
		},
	}
	url, client := mtlsAgent(t, inventoryHandler(agentInv))
	st := openStore(t)

	now := time.Now()
	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: url}}, client, st, quietLogger())
	invs := p.Gather(context.Background(), now)

	if len(invs) != 2 {
		t.Fatalf("got %d inventories, want 2 (local + agent)", len(invs))
	}
	var agent inventory.Inventory
	for _, inv := range invs {
		if len(inv.Containers) == 1 {
			agent = inv
		}
	}
	if agent.Host != "home" {
		t.Errorf("agent host = %q, want hub-controlled name %q", agent.Host, "home")
	}

	status, found, err := st.GetAgent("home")
	if err != nil || !found {
		t.Fatalf("GetAgent: found=%v err=%v", found, err)
	}
	if !status.LastOK || status.ConsecutiveFailures != 0 {
		t.Errorf("status = %+v, want LastOK and 0 failures", status)
	}
}

func TestFetchAgentRefusesRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(inventory.Inventory{V: inventory.WireVersion, Docker: inventory.DockerOK})
	}))
	t.Cleanup(target.Close)
	url, client := mtlsAgent(t, http.RedirectHandler(target.URL, http.StatusFound))

	a := Agent{Name: "home", URL: url}
	p := NewPoller(emptyLocal{}, []Agent{a}, client, openStore(t), quietLogger())
	if _, _, err := p.fetchAgent(context.Background(), a); err == nil {
		t.Error("fetchAgent followed a redirect, want the poll to fail")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("redirect target was requested %d times, want 0", n)
	}
}

func TestFetchAgentCapsResponseSize(t *testing.T) {
	// Valid JSON the decoder would accept, were it allowed to read all of it.
	oversized := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"x":"`)
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxInventoryBytes))
		_, _ = io.WriteString(w, `"}`)
	})
	url, client := mtlsAgent(t, oversized)

	a := Agent{Name: "home", URL: url}
	p := NewPoller(emptyLocal{}, []Agent{a}, client, openStore(t), quietLogger())
	if _, _, err := p.fetchAgent(context.Background(), a); err == nil {
		t.Error("fetchAgent accepted a response past maxInventoryBytes, want the poll to fail")
	}
}

func TestGatherLocalReadTimesOut(t *testing.T) {
	st := openStore(t)
	p := NewPoller(wedgedLocal{}, nil, nil, st, quietLogger())
	p.localTimeout = 100 * time.Millisecond

	done := make(chan []inventory.Inventory, 1)
	go func() { done <- p.Gather(context.Background(), time.Now()) }()

	select {
	case invs := <-done:
		if len(invs) != 1 {
			t.Fatalf("got %d inventories, want 1 (degraded local)", len(invs))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Gather never returned: a wedged local daemon stalls this and every later cycle")
	}
}

func TestRecordAgentFailureKeepsLastSuccess(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())

	reached := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	p.recordAgent("home", true, inventory.WireVersion, time.Time{}, reached)
	attempted := time.Now().Truncate(time.Second)
	p.recordAgent("home", false, 0, time.Time{}, attempted)

	status, found, err := st.GetAgent("home")
	if err != nil || !found {
		t.Fatalf("GetAgent: found=%v err=%v", found, err)
	}
	if !status.LastPoll.Equal(attempted) {
		t.Errorf("LastPoll = %v, want the failed attempt at %v", status.LastPoll, attempted)
	}
	if !status.LastSuccess.Equal(reached) {
		t.Errorf("LastSuccess = %v, want the last poll that reached the agent at %v; the agents card labels this field successful", status.LastSuccess, reached)
	}
}

func TestRecordAgentReportsStreakAndRecovery(t *testing.T) {
	st := openStore(t)
	p := NewPoller(emptyLocal{}, nil, nil, st, quietLogger())
	now := time.Now()

	if fails, recovered := p.recordAgent("home", false, 0, time.Time{}, now); fails != 1 || recovered {
		t.Errorf("first failure: fails=%d recovered=%v, want 1/false", fails, recovered)
	}
	if fails, _ := p.recordAgent("home", false, 0, time.Time{}, now); fails != 2 {
		t.Errorf("second failure: fails=%d, want 2", fails)
	}
	if fails, recovered := p.recordAgent("home", true, inventory.WireVersion, time.Time{}, now); fails != 2 || !recovered {
		t.Errorf("recovery: fails=%d recovered=%v, want the ended streak of 2 and true", fails, recovered)
	}
	if fails, recovered := p.recordAgent("home", true, inventory.WireVersion, time.Time{}, now); fails != 0 || recovered {
		t.Errorf("steady state: fails=%d recovered=%v, want 0/false; a healthy poll must stay silent", fails, recovered)
	}
}

func TestGatherAgentDownIncrementsFailures(t *testing.T) {
	st := openStore(t)

	// Nothing listens on port 1: the dial is refused.
	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: "https://127.0.0.1:1"}},
		NewClient(tls.Certificate{}, x509.NewCertPool()), st, quietLogger())
	p.pollTimeout = time.Second

	now := time.Now()
	invs := p.Gather(context.Background(), now)
	if len(invs) != 1 {
		t.Fatalf("got %d inventories, want 1 (local only; agent down)", len(invs))
	}
	status, found, err := st.GetAgent("home")
	if err != nil || !found {
		t.Fatalf("GetAgent: found=%v err=%v", found, err)
	}
	if status.LastOK || status.ConsecutiveFailures != 1 {
		t.Errorf("status = %+v, want !LastOK and 1 failure", status)
	}

	p.Gather(context.Background(), now)
	status, _, _ = st.GetAgent("home")
	if status.ConsecutiveFailures != 2 {
		t.Errorf("ConsecutiveFailures = %d, want 2", status.ConsecutiveFailures)
	}
}

func TestGatherAgentRecoveryResetsFailures(t *testing.T) {
	url, client := mtlsAgent(t, inventoryHandler(inventory.Inventory{V: inventory.WireVersion, Docker: inventory.DockerOK}))
	st := openStore(t)
	if err := st.PutAgent(store.AgentStatus{Name: "home", LastOK: false, ConsecutiveFailures: 5, DownNotified: true}); err != nil {
		t.Fatal(err)
	}

	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: url}}, client, st, quietLogger())
	p.Gather(context.Background(), time.Now())

	status, _, _ := st.GetAgent("home")
	if !status.LastOK || status.ConsecutiveFailures != 0 {
		t.Errorf("status = %+v, want LastOK and 0 failures after recovery", status)
	}
	if !status.DownNotified {
		t.Error("DownNotified must be carried through (the notifier owns its reset)")
	}
}

func TestAgentInventoriesKeepsLastKnown(t *testing.T) {
	agentInv := inventory.Inventory{
		V: inventory.WireVersion, Host: "raspberrypi", Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			{Name: "gitea", Image: "gitea/gitea:1.24.3", State: "running"},
		},
	}
	var fail atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/inventory", func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentInv)
	})
	url, client := mtlsAgent(t, mux)
	st := openStore(t)
	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: url}}, client, st, quietLogger())

	if got := p.AgentInventories(); len(got) != 0 {
		t.Fatalf("before any poll: %d inventories, want 0", len(got))
	}

	p.Gather(context.Background(), time.Now())
	snap := p.AgentInventories()
	if len(snap) != 1 || snap[0].Host != "home" || len(snap[0].Containers) != 1 {
		t.Fatalf("after success: %+v, want home's inventory with one container", snap)
	}

	fail.Store(true)
	p.Gather(context.Background(), time.Now())
	snap = p.AgentInventories()
	if len(snap) != 1 || len(snap[0].Containers) != 1 {
		t.Errorf("after failed poll: %+v, want the last-known inventory retained", snap)
	}
}

func TestGatherAgentTimeout(t *testing.T) {
	release := make(chan struct{})
	hang := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release })
	url, client := mtlsAgent(t, hang)
	t.Cleanup(func() { close(release) }) // runs before the server Close registered in mtlsAgent

	st := openStore(t)
	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: url}}, client, st, quietLogger())
	p.pollTimeout = 200 * time.Millisecond

	start := time.Now()
	invs := p.Gather(context.Background(), time.Now())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Gather took %v; per-agent timeout did not fire", elapsed)
	}
	if len(invs) != 1 {
		t.Fatalf("got %d inventories, want 1 (agent timed out)", len(invs))
	}
	if status, _, _ := st.GetAgent("home"); status.LastOK {
		t.Error("want LastOK=false after timeout")
	}
}

func TestFetchAgentCapsContainerCount(t *testing.T) {
	for _, tc := range []struct {
		n       int
		wantErr bool
	}{{maxContainers, false}, {maxContainers + 1, true}} {
		inv := inventory.Inventory{V: inventory.WireVersion, Docker: inventory.DockerOK, Containers: make([]inventory.Container, tc.n)}
		url, client := mtlsAgent(t, inventoryHandler(inv))
		a := Agent{Name: "home", URL: url}
		p := NewPoller(emptyLocal{}, []Agent{a}, client, openStore(t), quietLogger())
		if _, _, err := p.fetchAgent(context.Background(), a); (err != nil) != tc.wantErr {
			t.Errorf("%d containers: err = %v, want error %v", tc.n, err, tc.wantErr)
		}
	}
}

func TestGatherShutdownIsNotAnAgentFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	url, client := mtlsAgent(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	st := openStore(t)
	if err := st.PutAgent(store.AgentStatus{Name: "home", LastOK: true}); err != nil {
		t.Fatal(err)
	}
	p := NewPoller(emptyLocal{}, []Agent{{Name: "home", URL: url}}, client, st, quietLogger())
	p.Gather(ctx, time.Now())

	if status, _, _ := st.GetAgent("home"); !status.LastOK || status.ConsecutiveFailures != 0 {
		t.Errorf("status = %+v, want it untouched by a shutdown", status)
	}
}
