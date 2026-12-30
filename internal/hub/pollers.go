package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/store"
)

const (
	agentPollTimeout = 10 * time.Second
	// localReadTimeout bounds the local socket read. The Docker client sets no
	// request timeout on a unix socket, so a wedged daemon would otherwise block
	// Gather forever and stall every later cycle.
	localReadTimeout = 10 * time.Second
	// maxInventoryBytes and maxContainers cap one agent response, far above any
	// real host, so a broken or hostile agent cannot fill the hub's memory or
	// swamp the dashboard. The byte cap alone is not enough: an empty container
	// is 3 bytes on the wire and far more once decoded and rendered.
	maxInventoryBytes = 1 << 20
	maxContainers     = 2000
)

// Agent identifies one agent to poll; its own type keeps hub independent of config.
type Agent struct {
	Name string
	URL  string
}

// localReader is a seam: *inventory.Reader in production, a fake in tests.
type localReader interface {
	Read(ctx context.Context) (inventory.Inventory, error)
}

var _ localReader = (*inventory.Reader)(nil)

// Poller gathers the local and agent inventories; a slow or failed agent is dropped, never blocking the cycle.
type Poller struct {
	local        localReader
	agents       []Agent
	client       *http.Client
	store        *store.Store
	logger       *slog.Logger
	pollTimeout  time.Duration
	localTimeout time.Duration

	mu          sync.Mutex
	lastByAgent map[string]inventory.Inventory
}

// NewPoller builds a Poller; client may be nil only when agents is empty (local-only hub).
func NewPoller(local localReader, agents []Agent, client *http.Client, st *store.Store, logger *slog.Logger) *Poller {
	return &Poller{
		local:        local,
		agents:       agents,
		client:       client,
		store:        st,
		logger:       logger,
		pollTimeout:  agentPollTimeout,
		localTimeout: localReadTimeout,
		lastByAgent:  make(map[string]inventory.Inventory),
	}
}

// AgentInventories returns each agent's most recently polled inventory, in
// configuration order, skipping agents never yet reached. An unreachable
// agent keeps its last known inventory rather than flapping off the
// dashboard; the dashboard marks those rows stale from the stored agent
// status, and the Settings agent card and the down notification carry the same signal.
func (p *Poller) AgentInventories() []inventory.Inventory {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]inventory.Inventory, 0, len(p.agents))
	for _, a := range p.agents {
		if inv, ok := p.lastByAgent[a.Name]; ok {
			out = append(out, inv)
		}
	}
	return out
}

// NewClient builds the hub's mTLS dialer; the TLS 1.3 floor matches the agent.
// It never follows a redirect: an agent has no reason to send one, and
// following it would let a compromised agent point the hub at any URL,
// plaintext included.
func NewClient(cert tls.Certificate, pool *x509.CertPool) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      pool,
				MinVersion:   tls.VersionTLS13,
			},
		},
	}
}

// Gather reads the local socket and every agent in parallel; now stamps agent poll status.
func (p *Poller) Gather(ctx context.Context, now time.Time) []inventory.Inventory {
	type slot struct {
		inv     inventory.Inventory
		include bool
	}
	slots := make([]slot, 1+len(p.agents))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		lctx, cancel := context.WithTimeout(ctx, p.localTimeout)
		defer cancel()
		inv, err := p.local.Read(lctx)
		if err != nil {
			p.logger.Warn("local docker read degraded", "err", err)
		}
		slots[0] = slot{inv: inv, include: true}
	}()

	for i, a := range p.agents {
		wg.Add(1)
		go func(i int, a Agent) {
			defer wg.Done()
			actx, cancel := context.WithTimeout(ctx, p.pollTimeout)
			defer cancel()
			inv, certNotAfter, err := p.fetchAgent(actx, a)
			if err != nil && ctx.Err() != nil {
				return // the failure records the shutdown, not the agent
			}
			if err != nil {
				fails, _ := p.recordAgent(a.Name, false, 0, time.Time{}, now)
				p.logger.Warn("agent poll failed", "agent", a.Name, "consecutive_failures", fails, "err", err)
				return
			}
			inv.Host = a.Name // hub owns the display name, not the agent's hostname
			if inv.V != inventory.WireVersion {
				p.logger.Warn("agent wire version mismatch", "agent", a.Name, "agent_v", inv.V, "hub_v", inventory.WireVersion)
			}
			// A healthy poll stays silent, so the recovery line is what closes a
			// run of failures; without it the log cannot say when an agent came back.
			if fails, recovered := p.recordAgent(a.Name, true, inv.V, certNotAfter, now); recovered {
				p.logger.Info("agent reachable again", "agent", a.Name, "after_failures", fails)
			}
			p.mu.Lock()
			p.lastByAgent[a.Name] = inv
			p.mu.Unlock()
			slots[1+i] = slot{inv: inv, include: true}
		}(i, a)
	}
	wg.Wait()

	out := make([]inventory.Inventory, 0, len(slots))
	for _, s := range slots {
		if s.include {
			out = append(out, s.inv)
		}
	}
	return out
}

// fetchAgent retrieves an agent's inventory and the NotAfter of the leaf cert it
// served, used to detect a renewed-but-uninstalled bundle. A missing TLS state
// or peer chain yields a zero time.
func (p *Poller) fetchAgent(ctx context.Context, a Agent) (inventory.Inventory, time.Time, error) {
	u := strings.TrimRight(a.URL, "/") + "/v1/inventory"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return inventory.Inventory{}, time.Time{}, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return inventory.Inventory{}, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return inventory.Inventory{}, time.Time{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var inv inventory.Inventory
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInventoryBytes)).Decode(&inv); err != nil {
		return inventory.Inventory{}, time.Time{}, fmt.Errorf("decode inventory: %w", err)
	}
	if n := len(inv.Containers); n > maxContainers {
		return inventory.Inventory{}, time.Time{}, fmt.Errorf("inventory lists %d containers, limit %d", n, maxContainers)
	}
	var certNotAfter time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certNotAfter = resp.TLS.PeerCertificates[0].NotAfter
	}
	return inv, certNotAfter, nil
}

// recordAgent updates poll status; DownNotified is the notifier's gate, left
// untouched. LastPoll stamps every attempt, LastSuccess only the ones that
// reached the agent. On an OK poll it also records the agent's wire version and
// served-cert expiry (the latter only when non-zero); a failed poll leaves both
// intact. It returns the consecutive-failure count, which is the streak after
// this attempt when it failed and the streak this attempt ended when it
// succeeded, with recovered set only in the latter case.
func (p *Poller) recordAgent(name string, ok bool, wireV int, certNotAfter, now time.Time) (fails int, recovered bool) {
	st, _, err := p.store.GetAgent(name)
	if err != nil {
		p.logger.Warn("read agent status", "agent", name, "err", err)
	}
	fails = st.ConsecutiveFailures
	st.Name = name
	st.LastPoll = now
	st.LastOK = ok
	if ok {
		recovered = fails > 0
		st.LastSuccess = now
		st.ConsecutiveFailures = 0
		st.LastWireV = wireV
		if !certNotAfter.IsZero() {
			st.CertNotAfter = certNotAfter
		}
	} else {
		st.ConsecutiveFailures++
		fails = st.ConsecutiveFailures
	}
	if err := p.store.PutAgent(st); err != nil {
		p.logger.Warn("persist agent status", "agent", name, "err", err)
	}
	return fails, recovered
}
