package webui

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NeziaProject/nezia-helper/internal/sshops"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := New("test", logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAllowedPort("18080")
	return srv
}

func TestSecurityGuardsRejectMissingTokenAndBadHost(t *testing.T) {
	t.Parallel()
	srv := newTestServer(t)
	h := srv.Handler()

	ctx := context.Background()

	// DNS rebinding attempt (evil Host header) -> 403
	reqBadHost := httptest.NewRequestWithContext(ctx, http.MethodGet, "/?k="+srv.Token(), http.NoBody)
	reqBadHost.Host = "evil.example.com:18080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host, got %d", rec.Code)
	}

	// Missing token on index -> 401
	reqNoTok := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", http.NoBody)
	reqNoTok.Host = "127.0.0.1:18080"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, reqNoTok)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec2.Code)
	}

	// Missing token on /api/probe -> 401
	reqAPI := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/probe", strings.NewReader(`{}`))
	reqAPI.Host = "127.0.0.1:18080"
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, reqAPI)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/probe without token, got %d", rec3.Code)
	}

	// Valid token on index -> 200 HTML with CSP header
	reqOK := httptest.NewRequestWithContext(ctx, http.MethodGet, "/?k="+srv.Token(), http.NoBody)
	reqOK.Host = "127.0.0.1:18080"
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, reqOK)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid index, got %d", rec4.Code)
	}
	if rec4.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options: DENY header")
	}
}

func TestDownloadConfAndShutdownWipesRAM(t *testing.T) {
	t.Parallel()
	srv := newTestServer(t)
	h := srv.Handler()

	confBytes := []byte("[Interface]\nPrivateKey = secret\n")
	srv.mu.Lock()
	srv.result = &sshops.InstallResult{AdminConf: confBytes, HasConf: true}
	srv.mu.Unlock()

	ctx := context.Background()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/download-conf?k="+srv.Token(), http.NoBody)
	req.Host = "127.0.0.1:18080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("download-conf got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "[Interface]") {
		t.Fatalf("unexpected conf body: %q", rec.Body.String())
	}

	// Shutdown wipes AdminConf in RAM
	reqShut := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/shutdown", http.NoBody)
	reqShut.Host = "127.0.0.1:18080"
	reqShut.Header.Set(tokenHeaderName, srv.Token())
	recShut := httptest.NewRecorder()
	h.ServeHTTP(recShut, reqShut)
	if recShut.Code != http.StatusOK {
		t.Fatalf("shutdown got %d", recShut.Code)
	}

	for i, b := range confBytes {
		if b != 0 {
			t.Fatalf("AdminConf byte %d was not zeroed on shutdown", i)
		}
	}
}
