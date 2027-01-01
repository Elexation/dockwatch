// Package httpd serves the hub's session-gated web UI: routing, the session gate,
// the setup/login/logout flows, and the HTTP/TLS transport (plain HTTP, or TLS
// behind a port-sharing listener that redirects plaintext requests to https).
package httpd

import (
	"context"
	"io/fs"
	"net/http"
	"sync"
	"time"

	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/store"
	"github.com/elexation/dockwatch/internal/web"
)

const (
	sessionCookie = "dw_session"
	themeCookie   = "dw_theme"
	layoutCookie  = "dw_layout"
	defaultTTL    = 30 * 24 * time.Hour // sliding session lifetime
	maxBodyBytes  = 16 << 10            // every POST is a short form or empty

	// Allows own script, styles and requests only, and no framing.
	contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)

// LocalReader is the dashboard's slice of inventory.Reader (an interface for testing).
type LocalReader interface {
	Read(ctx context.Context) (inventory.Inventory, error)
}

// Config carries the server's dependencies and deployment-derived flags.
type Config struct {
	Renderer         *web.Renderer
	Store            *store.Store
	Local            LocalReader
	StaticFS         fs.FS
	LocalName        string // display name for the hub's own host
	NotificationsOff bool   // DW_NTFY_TOPIC unset
	SecureCookie     bool   // DW_HTTPS or DW_TRUSTED_PROXY
	APITokenSHA256   []byte // DW_API_TOKEN_SHA256; nil leaves the API unregistered

	// Check-now wiring into the hub scheduler and poller. Each func is
	// optional: nil degrades its feature (no manual checks, no agent rows)
	// instead of panicking.
	Trigger          func()                       // Scheduler.Trigger
	CheckRunning     func() bool                  // Scheduler.Running
	LastCycleDone    func() time.Time             // Scheduler.LastCycle
	AgentInventories func() []inventory.Inventory // Poller.AgentInventories; last-known, not live

	// Transport, consumed by Serve.
	Port         int    // listen port
	HTTPS        bool   // DW_HTTPS: serve TLS behind the port-sharing redirect listener
	TLSCert      string // DW_TLS_CERT; empty pairs with TLSKey to mean self-signed
	TLSKey       string // DW_TLS_KEY
	CertsDir     string // DW_CERTS; a self-signed UI cert lives under <CertsDir>/ui
	Domain       string // DW_DOMAIN: canonical host for the https redirect
	TrustedProxy bool   // DW_TRUSTED_PROXY: drops the port from the redirect target

	SessionTTL time.Duration // zero means defaultTTL
	Now        func() time.Time
}

// Server is the hub's web UI handler.
type Server struct {
	cfg     Config
	handler http.Handler
	now     func() time.Time
	ttl     time.Duration
	guard   *authGuard

	apiMu sync.Mutex
	// apiTriggered is the last accepted API check, zero before the first. It is
	// never persisted, so the cooldown runs on the monotonic clock and a
	// wall-clock jump cannot stretch or skip it.
	apiTriggered time.Time
}

// New builds a Server with its routes registered.
func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ttl := cfg.SessionTTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	s := &Server{cfg: cfg, now: cfg.Now, ttl: ttl, guard: newAuthGuard(cfg.Now)}
	s.routes()
	return s
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	// Session-gated pages and the check-now endpoints.
	mux.HandleFunc("GET /{$}", s.requireSession(s.dashboard))
	mux.HandleFunc("POST /check", s.requireSession(s.checkNow))
	mux.HandleFunc("GET /check", s.requireSession(s.checkStatus))
	mux.HandleFunc("GET /settings", s.requireSession(s.settingsPage))
	mux.HandleFunc("POST /settings/password", s.requireSession(s.passwordSubmit))
	// Unauthenticated surface.
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("GET /setup", s.setupForm)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /healthz", s.healthz)
	if s.cfg.StaticFS != nil {
		mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(s.cfg.StaticFS)))
	}
	// Token-gated API, absent unless a token hash is configured.
	if s.cfg.APITokenSHA256 != nil {
		mux.HandleFunc("GET /api/v1/status", s.requireToken(s.apiStatus))
		mux.HandleFunc("POST /api/v1/check", s.requireToken(s.apiCheck))
	}
	// SameSite=Strict still sends the session cookie from sibling subdomains;
	// the cross-origin check rejects those POSTs too.
	s.handler = s.secureHeaders(http.MaxBytesHandler(http.NewCrossOriginProtection().Handler(mux), maxBodyBytes))
}

// Handler returns the routed handler.
func (s *Server) Handler() http.Handler { return s.handler }
