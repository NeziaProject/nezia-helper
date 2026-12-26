package webui

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NeziaProject/nezia-helper/internal/sshops"
)

type connectPayload struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	Password            string `json:"password"`
	PrivateKey          string `json:"private_key"`
	Passphrase          string `json:"passphrase"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
	Domain              string `json:"domain"`
	Endpoint            string `json:"endpoint"`
	NodeName            string `json:"node_name"`
	Lite                bool   `json:"lite"`
	PanelPort           int    `json:"panel_port"`
}

func (p *connectPayload) toCredentials() *sshops.Credentials {
	return &sshops.Credentials{
		Host:                p.Host,
		Port:                p.Port,
		User:                p.User,
		Password:            []byte(p.Password),
		PrivateKey:          []byte(p.PrivateKey),
		Passphrase:          []byte(p.Passphrase),
		ExpectedFingerprint: p.ExpectedFingerprint,
	}
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	var payload connectPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	creds := payload.toCredentials()
	defer creds.Wipe()

	res, err := sshops.Probe(r.Context(), creds)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleInstall(w http.ResponseWriter, r *http.Request) {
	var payload connectPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "installation already in progress")
		return
	}
	s.running = true
	s.events = nil
	s.mu.Unlock()

	creds := payload.toCredentials()
	ep := strings.TrimSpace(payload.Endpoint)
	if ep == "" {
		ep = strings.TrimSpace(payload.Host)
	}
	opts := &sshops.InstallOptions{
		Domain:   payload.Domain,
		Endpoint: ep,
		NodeName: payload.NodeName,
		Lite:     payload.Lite,
		UseSudo:  strings.TrimSpace(payload.User) != "" && strings.TrimSpace(payload.User) != "root",
	}

	panelPort := resolvePanelPort(payload.PanelPort)
	go s.runInstallJob(creds, opts, panelPort)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (s *Server) runInstallJob(creds *sshops.Credentials, opts *sshops.InstallOptions, panelPort int) {
	defer func() {
		creds.Wipe()
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	s.broadcast(Event{Type: eventTypeStage, Stage: "ssh", Message: "Connecting over pinned SSH..."})
	client, err := sshops.DialPinned(ctx, creds)
	creds.Wipe()
	if err != nil {
		s.broadcast(Event{Type: eventTypeError, Message: err.Error()})
		return
	}

	s.broadcast(Event{Type: eventTypeStage, Stage: "download", Message: "Installing Nezia Control Plane..."})
	res, err := sshops.RunInstall(ctx, client, opts, func(stage, line string) {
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

	s.broadcast(Event{Type: eventTypeStage, Stage: "ready", Message: "Opening encrypted local tunnel to Control Plane..."})
	remoteAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(panelPort))
	tun, tunErr := sshops.StartTunnel(context.Background(), client, "127.0.0.1:0", remoteAddr)
	if tunErr == nil {
		_, port, _ := net.SplitHostPort(tun.Addr())
		setupPath := "/"
		if res.SetupToken != "" {
			setupPath = "/setup?token=" + res.SetupToken
		}
		res.TunnelURL = "http://127.0.0.1:" + port + setupPath
	} else {
		s.log.Warn("could not start built-in loopback tunnel", "error", tunErr)
	}

	s.storeSession(client, tun, res)

	s.broadcast(Event{Type: eventTypeDone, Stage: "done", Result: res})
}

func (s *Server) broadcast(ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan Event, 64)
	s.mu.Lock()
	history := make([]Event, len(s.events))
	copy(history, s.events)
	s.subs[ch] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()

	for i := range history {
		writeSSE(w, flusher, &history[i])
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			writeSSE(w, flusher, &ev)
		}
	}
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
