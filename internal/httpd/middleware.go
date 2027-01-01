package httpd

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/elexation/dockwatch/internal/auth"
	"github.com/elexation/dockwatch/internal/store"
)

// secureHeaders sets the browser protection headers on every response.
func (s *Server) secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", contentPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Proxy only: with DW_HTTPS it would break plain HTTP services on other ports of this host.
		if s.cfg.TrustedProxy {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// clientAddr returns the visitor's address for logging.
func (s *Server) clientAddr(r *http.Request) string {
	if s.cfg.TrustedProxy {
		// The proxy appends last; a client can forge the earlier entries.
		if fwd := r.Header.Values("X-Forwarded-For"); len(fwd) > 0 {
			last := fwd[len(fwd)-1]
			return strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// requireSession admits only requests with a valid session cookie, redirecting
// the rest to the entry page; a valid session has its expiry slid forward.
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.validSession(r)
		if !ok {
			s.clearSessionCookie(w)
			http.Redirect(w, r, s.entryPath(), http.StatusSeeOther)
			return
		}
		s.slide(w, sess)
		next(w, r)
	}
}

// entryPath is /setup while setup is still armed, else /login.
func (s *Server) entryPath() string {
	if s.adminExists() {
		return "/login"
	}
	return "/setup"
}

// validSession returns the live session for the request's cookie, evicting one
// that has expired or was minted under an older password.
func (s *Server) validSession(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return store.Session{}, false
	}
	sess, found, err := s.cfg.Store.GetSession(c.Value)
	if err != nil || !found {
		return store.Session{}, false
	}
	admin, found, err := s.cfg.Store.GetAdmin()
	if err != nil || !found {
		return store.Session{}, false
	}
	// The epoch check, not ClearSessions, is what evicts on a password change: a
	// login that verified the old hash can write a session back after the wipe.
	if !s.now().Before(sess.Expiry) || sess.Epoch != admin.Epoch {
		_ = s.cfg.Store.DeleteSession(sess.ID)
		return store.Session{}, false
	}
	return sess, true
}

// slide advances a session's expiry, but only after it drops a day below the
// ceiling, so steady browsing does not write to bbolt every request.
func (s *Server) slide(w http.ResponseWriter, sess store.Session) {
	now := s.now()
	if sess.Expiry.Sub(now) > s.ttl-24*time.Hour {
		return
	}
	if found, err := s.cfg.Store.ExtendSession(sess.ID, now.Add(s.ttl)); err == nil && found {
		s.setSessionCookie(w, sess.ID)
	}
}

// startSession creates and persists a new session for admin and sets its cookie.
// admin must be the record the caller verified against, so the epoch matches it.
func (s *Server) startSession(w http.ResponseWriter, admin store.Admin) error {
	id, err := auth.NewSessionID()
	if err != nil {
		return err
	}
	sess := store.Session{ID: id, Username: admin.Username, Expiry: s.now().Add(s.ttl), Epoch: admin.Epoch}
	if err := s.cfg.Store.PutSession(sess); err != nil {
		return err
	}
	s.setSessionCookie(w, id)
	return nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SecureCookie,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.ttl / time.Second),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SecureCookie,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
