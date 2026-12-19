// Package webui serves the loopback-only embedded setup wizard (BI-014).
package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NeziaProject/nezia-helper/internal/sshops"
)

//go:embed assets/*
var assetsFS embed.FS

const (
	tokenHeaderName = "X-Installer-Token"
	maxJSONBody     = 128 * 1024
	eventTypeError  = "error"
	eventTypeStage  = "stage"
	eventTypeLog    = "log"
	eventTypeDone   = "complete"
)

// Event represents one SSE message streamed to the browser wizard.
type Event struct {
	Type    string                `json:"type"` // log | stage | error | complete
	Stage   string                `json:"stage,omitempty"`
	Message string                `json:"message,omitempty"`
	Result  *sshops.InstallResult `json:"result,omitempty"`
}

// Server owns the loopback HTTP API, active SSH session, and temporary tunnel.
type Server struct {
	token      string
	version    string
	log        *slog.Logger
	onShutdown func()
	assets     fs.FS

	mu           sync.Mutex
	allowedHost  map[string]struct{}
	running      bool
	lastActivity time.Time
	events       []Event
	subs         map[chan Event]struct{}
	sshClient    *ssh.Client
	tunnel       *sshops.LocalTunnel
	result       *sshops.InstallResult
}

// New creates a loopback-only wizard server with a fresh 256-bit session token.
func New(version string, log *slog.Logger, onShutdown func()) (*Server, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generating session token: %w", err)
	}
	subFS, err := fs.Sub(assetsFS, "assets")
	if err != nil {
		return nil, err
	}
	return &Server{
		token:        base64.RawURLEncoding.EncodeToString(buf),
		version:      version,
		log:          log,
		onShutdown:   onShutdown,
		assets:       subFS,
		allowedHost:  make(map[string]struct{}),
		lastActivity: time.Now(),
		subs:         make(map[chan Event]struct{}),
	}, nil
}

// Token returns the ephemeral per-run authentication token.
func (s *Server) Token() string { return s.token }

// SetAllowedPort registers the exact loopback Host values accepted (anti-DNS-rebinding).
func (s *Server) SetAllowedPort(port string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowedHost = map[string]struct{}{
		"127.0.0.1:" + port: {},
		"localhost:" + port: {},
	}
}

// Handler returns the guarded http.Handler for the local wizard server.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(s.assets)))
	mux.HandleFunc("POST /api/probe", s.requireToken(s.handleProbe))
	mux.HandleFunc("POST /api/install", s.requireToken(s.handleInstall))
	mux.HandleFunc("POST /api/update", s.requireToken(s.handleUpdate))
	mux.HandleFunc("POST /api/tunnel", s.requireToken(s.handleTunnel))
	mux.HandleFunc("POST /api/ping", s.requireToken(s.handlePing))
	mux.HandleFunc("GET /api/events", s.requireToken(s.handleEvents))
	mux.HandleFunc("GET /api/download-conf", s.requireToken(s.handleDownloadConf))
	mux.HandleFunc("POST /api/shutdown", s.requireToken(s.handleShutdown))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isHostAllowed(r.Host) {
			http.Error(w, "Forbidden Host header", http.StatusForbidden)
			return
		}
		s.touchActivity()
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
		mux.ServeHTTP(w, r)
	})
}

// Close tears down active SSH tunnels/clients and wipes all cached artifacts in RAM.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnel != nil {
		_ = s.tunnel.Close()
		s.tunnel = nil
	}
	if s.sshClient != nil {
		_ = s.sshClient.Close()
		s.sshClient = nil
	}
	if s.result != nil {
		s.result.Wipe()
		s.result = nil
	}
}

func (s *Server) isHostAllowed(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.allowedHost) == 0 {
		return true
	}
	_, ok := s.allowedHost[host]
	return ok
}

func (s *Server) validToken(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get(tokenHeaderName)
		if tok == "" {
			tok = r.URL.Query().Get("k")
		}
		if !s.validToken(tok) {
			writeErr(w, http.StatusUnauthorized, "invalid or missing installer token")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.validToken(r.URL.Query().Get("k")) {
		http.Error(w, "Open the URL printed in your terminal (missing session token).", http.StatusUnauthorized)
		return
	}
	data, err := fs.ReadFile(s.assets, "index.html")
	if err != nil {
		http.Error(w, "missing UI asset", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxJSONBody))
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request payload")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{eventTypeError: msg})
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, ev *Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	flusher.Flush()
}
