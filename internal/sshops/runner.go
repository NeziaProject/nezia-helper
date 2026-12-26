package sshops

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	reSetup  = regexp.MustCompile(`/setup\?token=([A-Za-z0-9_-]{16,128})`)
	rePubURL = regexp.MustCompile(`https://[A-Za-z0-9.-]+(?::\d+)?(?:/setup\?token=[A-Za-z0-9_-]{16,128})?`)
)

// InstallResult carries Day-1 onboarding artifacts fetched strictly into RAM.
type InstallResult struct {
	AdminConf    []byte `json:"-"`
	HasConf      bool   `json:"has_conf"`
	VpnURI       string `json:"vpn_uri,omitempty"`
	SetupToken   string `json:"setup_token"`
	PanelURL     string `json:"panel_url,omitempty"`
	TunnelURL    string `json:"tunnel_url,omitempty"`
	AdoptedMode  bool   `json:"adopted_mode"`
	AgentOnly    bool   `json:"agent_only,omitempty"`
	RebootQueued bool   `json:"reboot_queued,omitempty"`
	Engine       string `json:"engine,omitempty"`
}

// Wipe clears sensitive config artifacts in memory on shutdown.
func (r *InstallResult) Wipe() {
	if r == nil {
		return
	}
	clear(r.AdminConf)
	r.AdminConf = nil
	r.VpnURI = ""
	r.SetupToken = ""
	r.PanelURL = ""
	r.TunnelURL = ""
	r.HasConf = false
}

// RunInstall executes Nezia 2.0's installer over the pinned SSH client, streams
// live progress lines via onEvent, and parses Day-1 setup artifacts.
func RunInstall(
	ctx context.Context,
	client *ssh.Client,
	opts *InstallOptions,
	onEvent func(stage, line string),
) (*InstallResult, error) {
	cmdStr, err := BuildRemoteCommand(opts)
	if err != nil {
		return nil, err
	}

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("opening SSH session: %w", err)
	}
	defer func() { _ = sess.Close() }()

	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw

	if startErr := sess.Start(cmdStr); startErr != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("starting remote installer: %w", startErr)
	}

	waitCh := make(chan error, 1)
	go func() {
		wErr := sess.Wait()
		_ = pw.Close()
		waitCh <- wErr
	}()

	var fullOut strings.Builder
	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := scanner.Text()
		fullOut.WriteString(line)
		fullOut.WriteByte('\n')
		if onEvent != nil {
			onEvent(DetectStage(line), line)
		}
	}
	_ = pr.Close()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return nil, ctx.Err()
	case wErr := <-waitCh:
		if wErr != nil {
			return nil, fmt.Errorf("remote installer exited with error: %w", wErr)
		}
	}

	res := ParseBootstrapOutput(fullOut.String())
	if opts.Lite || opts.SafeMerge {
		res.AdoptedMode = true
	}
	if opts.AgentOnly {
		res.AgentOnly = true
	}
	return res, nil
}

// ParseBootstrapOutput extracts one-time /setup token, public panel URL, engine,
// and Lite/Safe-Merge status from `nezia bootstrap` stdout.
func ParseBootstrapOutput(output string) *InstallResult {
	res := &InstallResult{}
	for raw := range strings.SplitSeq(output, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "vpn://"); idx >= 0 {
			res.VpnURI = strings.Fields(line[idx:])[0]
		}
		if strings.Contains(line, "Nezia Lite") || strings.Contains(line, "safe_merge=true") || strings.Contains(line, "Host Safe-Merge") {
			res.AdoptedMode = true
		}
		if strings.Contains(line, "NEZIA_REBOOT_REQUIRED") || strings.Contains(line, "Kernel Upgraded — Rebooting") {
			res.RebootQueued = true
		}
		if _, after, ok := strings.Cut(line, "Dataplane engine detected:"); ok {
			if fields := strings.Fields(strings.TrimSpace(after)); len(fields) > 0 {
				res.Engine = strings.TrimRight(fields[0], ",;(")
			}
		} else if _, after, ok := strings.Cut(line, "Engine="); ok {
			if fields := strings.Fields(strings.TrimSpace(after)); len(fields) > 0 {
				res.Engine = strings.TrimRight(fields[0], ",;(")
			}
		}
		if res.SetupToken == "" {
			if m := reSetup.FindStringSubmatch(line); m != nil {
				res.SetupToken = m[1]
			}
		}
		if res.PanelURL == "" && strings.Contains(line, "https://") && !strings.Contains(line, "raw.githubusercontent.com") && !strings.Contains(line, "github.com") {
			if m := rePubURL.FindString(line); m != "" {
				res.PanelURL = m
			}
		}
	}
	return res
}

// DetectStage maps a remote Nezia 2.0 installer log line to a 4-stage UI phase.
func DetectStage(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "ready for day-1 setup"), strings.Contains(low, "zero-ssh day-1"), strings.Contains(low, "control plane healthy"), strings.Contains(low, "nezia-agent installed"):
		return "ready"
	case strings.Contains(low, "deploying amneziawg"), strings.Contains(low, "initializing sqlite"), strings.Contains(low, "installing privilege-separated"), strings.Contains(low, "creating unprivileged"), strings.Contains(low, "dataplane engine detected"), strings.Contains(low, "role="):
		return "bootstrap"
	case strings.Contains(low, "installing curl"), strings.Contains(low, "resolving"), strings.Contains(low, "downloading"), strings.Contains(low, "sha-256"), strings.Contains(low, "verifying"), strings.Contains(low, "installed /usr/local/bin"):
		return "download"
	default:
		return ""
	}
}
