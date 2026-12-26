package webui

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NeziaProject/nezia-helper/internal/sshops"
)

const defaultPanelPort = 8443

func resolvePanelPort(port int) int {
	if port >= 1 && port <= 65535 {
		return port
	}
	return defaultPanelPort
}

func (s *Server) handlePing(w http.ResponseWriter, _ *http.Request) {
	s.touchActivity()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDownloadConf(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	var confCopy []byte
	if s.result != nil && len(s.result.AdminConf) > 0 {
		confCopy = make([]byte, len(s.result.AdminConf))
		copy(confCopy, s.result.AdminConf)
	}
	s.mu.Unlock()

	if len(confCopy) == 0 {
		http.Error(w, "admin config not available", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nezia-admin.conf"`)
	_, _ = w.Write(confCopy)
}

func (s *Server) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	s.Close()
	writeJSON(w, http.StatusOK, map[string]bool{"wiped": true})
	if s.onShutdown != nil {
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.onShutdown()
		}()
	}
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	var payload connectPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	creds := payload.toCredentials()
	defer creds.Wipe()

	client, err := sshops.DialPinned(r.Context(), creds)
	creds.Wipe()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	remoteAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(resolvePanelPort(payload.PanelPort)))
	tun, tunErr := sshops.StartTunnel(context.Background(), client, "127.0.0.1:0", remoteAddr)
	if tunErr != nil {
		_ = client.Close()
		writeErr(w, http.StatusBadGateway, "could not open SSH tunnel: "+tunErr.Error())
		return
	}

	_, localPort, _ := net.SplitHostPort(tun.Addr())
	res := &sshops.InstallResult{
		TunnelURL: "http://127.0.0.1:" + localPort + "/",
	}
	s.storeSession(client, tun, res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var payload connectPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "another operation is already in progress")
		return
	}
	s.running = true
	s.events = nil
	s.mu.Unlock()

	creds := payload.toCredentials()
	useSudo := strings.TrimSpace(payload.User) != "" && strings.TrimSpace(payload.User) != "root"
	panelPort := resolvePanelPort(payload.PanelPort)

	go s.runUpdateJob(creds, useSudo, panelPort)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (s *Server) runUpdateJob(creds *sshops.Credentials, useSudo bool, panelPort int) {
	defer func() {
		creds.Wipe()
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	s.broadcast(Event{Type: eventTypeStage, Stage: "ssh", Message: "Connecting over pinned SSH..."})
	client, err := sshops.DialPinned(ctx, creds)
	creds.Wipe()
	if err != nil {
		s.broadcast(Event{Type: eventTypeError, Message: err.Error()})
		return
	}

	s.broadcast(Event{Type: eventTypeStage, Stage: "download", Message: "Updating Nezia via verified OTA..."})
	res, err := sshops.RunUpdate(ctx, client, useSudo, func(stage, line string) {
		if stage != "" {
			s.broadcast(Event{Type: eventTypeStage, Stage: stage, Message: line})
		} else {
			s.broadcast(Event{Type: eventTypeLog, Message: line})
		}
	})
	if err != nil {
		_ = client.Close()
		s.broadcast(Event{Type: eventTypeError, Message: err.Error()})
		return
	}

	s.broadcast(Event{Type: eventTypeStage, Stage: "ready", Message: "Opening encrypted local tunnel to updated panel..."})
	remoteAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(panelPort))
	tun, tunErr := sshops.StartTunnel(context.Background(), client, "127.0.0.1:0", remoteAddr)
	if tunErr == nil {
		_, localPort, _ := net.SplitHostPort(tun.Addr())
		res.TunnelURL = "http://127.0.0.1:" + localPort + "/"
	} else {
		s.log.Warn("could not start built-in loopback tunnel after update", "error", tunErr)
	}

	s.storeSession(client, tun, res)
	s.broadcast(Event{Type: eventTypeDone, Stage: stageDone, Result: res})
}

func (s *Server) storeSession(client *ssh.Client, tun *sshops.LocalTunnel, res *sshops.InstallResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnel != nil {
		_ = s.tunnel.Close()
	}
	if s.sshClient != nil {
		_ = s.sshClient.Close()
	}
	s.sshClient = client
	s.tunnel = tun
	s.result = res
}

func (s *Server) touchActivity() {
	s.mu.Lock()
	s.lastActivity = time.Now()
	s.mu.Unlock()
}

// StartIdleWatchdog shuts the helper down cleanly if the browser tab was closed
// without clicking Finish (important for GUI-only Windows builds with no console).
func (s *Server) StartIdleWatchdog(ctx context.Context, idleNoTunnel, idleWithTunnel time.Duration) {
	ticker := time.NewTicker(15 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.mu.Lock()
				running := s.running
				hasTunnel := s.tunnel != nil
				idle := time.Since(s.lastActivity)
				s.mu.Unlock()

				if running {
					continue
				}
				limit := idleNoTunnel
				if hasTunnel {
					limit = idleWithTunnel
				}
				if limit > 0 && idle > limit {
					s.log.Info("auto-closing idle nezia-helper session", "idle", idle.Round(time.Second))
					if s.onShutdown != nil {
						s.onShutdown()
					}
					return
				}
			}
		}
	}()
}
