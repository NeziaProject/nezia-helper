package sshops

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// DefaultInstallScriptURL points to Nezia 2.0's verified GitHub OSS 1-command installer.
const DefaultInstallScriptURL = "https://raw.githubusercontent.com/NeziaProject/nezia/main/deploy/bootstrap/install.sh"

var (
	reDomain   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	reEndpoint = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}(:\d{1,5})?$`)
	reNodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSetup    = regexp.MustCompile(`/setup\?token=([A-Za-z0-9_-]{16,128})`)
	rePubURL   = regexp.MustCompile(`https://[A-Za-z0-9.-]+(?::\d+)?/setup\?token=[A-Za-z0-9_-]{16,128}`)
	reSafeURL  = regexp.MustCompile(`^https://[A-Za-z0-9./_-]+$`)
)

// InstallOptions controls flags passed to Nezia 2.0's `install.sh` / `nezia bootstrap`.
type InstallOptions struct {
	Domain           string
	Endpoint         string
	NodeName         string
	Lite             bool
	UseSudo          bool
	InstallScriptURL string
}

// InstallResult carries Day-1 onboarding artifacts fetched strictly into RAM.
type InstallResult struct {
	AdminConf   []byte `json:"-"`
	HasConf     bool   `json:"has_conf"`
	VpnURI      string `json:"vpn_uri,omitempty"`
	SetupToken  string `json:"setup_token"`
	PanelURL    string `json:"panel_url,omitempty"`
	TunnelURL   string `json:"tunnel_url,omitempty"`
	AdoptedMode bool   `json:"adopted_mode"`
	Engine      string `json:"engine,omitempty"`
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

// BuildRemoteCommand strictly validates every option against whitelists and
// builds a shell-injection-safe invocation of Nezia 2.0's installer.
func BuildRemoteCommand(opts *InstallOptions) (string, error) {
	scriptURL := strings.TrimSpace(opts.InstallScriptURL)
	if scriptURL == "" {
		scriptURL = DefaultInstallScriptURL
	}
	if !reSafeURL.MatchString(scriptURL) {
		return "", errors.New("invalid installer script URL")
	}
	if u, err := url.Parse(scriptURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("installer script URL must be valid https")
	}

	flags := make([]string, 0, 8)
	if opts.Lite {
		flags = append(flags, "--lite")
	}
	if d := strings.TrimSpace(opts.Domain); d != "" {
		if !reDomain.MatchString(d) {
			return "", errors.New("invalid domain name (expected FQDN like vpn.example.com)")
		}
		flags = append(flags, "--domain", d)
	}
	if ep := strings.TrimSpace(opts.Endpoint); ep != "" {
		if !reEndpoint.MatchString(ep) {
			return "", errors.New("invalid endpoint (expected host or host:port)")
		}
		flags = append(flags, "--endpoint", ep)
	}
	if nn := strings.TrimSpace(opts.NodeName); nn != "" {
		if !reNodeName.MatchString(nn) {
			return "", errors.New("invalid node name (use letters, digits, '.', '-', '_')")
		}
		flags = append(flags, "--node-name", nn)
	}

	sudoPrefix := ""
	if opts.UseSudo {
		sudoPrefix = "sudo "
	}
	runLine := sudoPrefix + `bash "$tmp"`
	if len(flags) > 0 {
		runLine += " " + strings.Join(flags, " ")
	}
	return fmt.Sprintf(`set -eu
if ! command -v curl >/dev/null 2>&1; then
  echo "==> Installing curl + ca-certificates..."
  if command -v apt-get >/dev/null 2>&1; then
    %senv DEBIAN_FRONTEND=noninteractive apt-get update -qq && %senv DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    %sdnf install -y -q curl ca-certificates
  elif command -v apk >/dev/null 2>&1; then
    %sapk add --no-cache curl ca-certificates bash
  else
    echo "ERROR: curl not found and no supported package manager (apt-get/dnf/apk)" >&2
    exit 1
  fi
fi
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL '%s' -o "$tmp"
%s`, sudoPrefix, sudoPrefix, sudoPrefix, sudoPrefix, scriptURL, runLine), nil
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
	if opts.Lite {
		res.AdoptedMode = true
	}
	return res, nil
}

// ParseBootstrapOutput extracts one-time /setup token, public panel URL, engine,
// and Lite/Safe-Merge status from `nezia bootstrap` stdout.
func ParseBootstrapOutput(output string) *InstallResult {
	res := &InstallResult{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "vpn://") {
			res.VpnURI = line
		}
		if strings.Contains(line, "Nezia Lite") || strings.Contains(line, "safe_merge=true") {
			res.AdoptedMode = true
		}
		if idx := strings.Index(line, "Dataplane engine detected:"); idx >= 0 {
			rest := strings.TrimSpace(line[idx+len("Dataplane engine detected:"):])
			if fields := strings.Fields(rest); len(fields) > 0 {
				res.Engine = strings.TrimRight(fields[0], ",;(")
			}
		}
		if res.SetupToken == "" {
			if m := reSetup.FindStringSubmatch(line); m != nil {
				res.SetupToken = m[1]
			}
		}
		if res.PanelURL == "" {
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
	case strings.Contains(low, "ready for day-1 setup"), strings.Contains(low, "control plane healthy"):
		return "ready"
	case strings.Contains(low, "initializing sqlite"), strings.Contains(low, "installing privilege-separated"), strings.Contains(low, "creating unprivileged"), strings.Contains(low, "dataplane engine detected"):
		return "bootstrap"
	case strings.Contains(low, "installing curl"), strings.Contains(low, "resolving"), strings.Contains(low, "downloading"), strings.Contains(low, "sha-256"), strings.Contains(low, "verifying"), strings.Contains(low, "installed /usr/local/bin"):
		return "download"
	default:
		return ""
	}
}
