package sshops

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
)

func TestBuildRemoteCommandValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		opts      InstallOptions
		wantSubs  []string
		forbidSub string
		wantErr   bool
	}{
		{
			name: "default standalone",
			opts: InstallOptions{},
			wantSubs: []string{
				"set -eu",
				"command -v curl",
				"curl -fsSL '" + DefaultInstallScriptURL + "' -o \"$tmp\"",
				`bash "$tmp"`,
			},
			forbidSub: "| bash",
		},
		{
			name: "lite domain endpoint node-name sudo",
			opts: InstallOptions{Lite: true, Domain: "vpn.example.com", Endpoint: "198.51.100.10", NodeName: "edge-1", UseSudo: true},
			wantSubs: []string{
				"sudo env DEBIAN_FRONTEND=noninteractive apt-get",
				`sudo bash "$tmp" --non-interactive --lite --domain vpn.example.com --endpoint 198.51.100.10 --node-name edge-1`,
			},
			forbidSub: "| sudo bash",
		},
		{
			name:    "reject shell injection in domain",
			opts:    InstallOptions{Domain: "vpn.example.com; rm -rf /"},
			wantErr: true,
		},
		{
			name:    "reject command substitution in url",
			opts:    InstallOptions{InstallScriptURL: "https://example.com/$(whoami)"},
			wantErr: true,
		},
		{
			name:    "reject http url",
			opts:    InstallOptions{InstallScriptURL: "http://example.com/install.sh"},
			wantErr: true,
		},
		{
			name:    "reject bad endpoint",
			opts:    InstallOptions{Endpoint: "198.51.100.10; id"},
			wantErr: true,
		},
		{
			name:    "reject bad node name",
			opts:    InstallOptions{NodeName: "-bad name"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := BuildRemoteCommand(&tc.opts)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got cmd=%q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, want := range tc.wantSubs {
				if !strings.Contains(got, want) {
					t.Fatalf("cmd = %q, want substring %q", got, want)
				}
			}
			if tc.forbidSub != "" && strings.Contains(got, tc.forbidSub) {
				t.Fatalf("cmd = %q, must not contain %q", got, tc.forbidSub)
			}
		})
	}
}

func TestParseBootstrapOutputAndProbe(t *testing.T) {
	t.Parallel()

	sample := `
◆ NEZIA 2.0 Bootstrap — Nezia Lite (Safe-Merge Adopt)
  ✓ Dataplane engine detected: docker (existing instances: 2, safe_merge=true)
==> Initializing SQLite WAL database, local node token, and Day-1 setup token...
  ✓ Control Plane healthy on http://127.0.0.1:8443
  Setup URL:         http://127.0.0.1:8443/setup?token=CFT1mHMeGfORI7sH5gkV28KWwDJ9l5r85z5vlr_Goow
`
	res := ParseBootstrapOutput(sample)
	if res.SetupToken != "CFT1mHMeGfORI7sH5gkV28KWwDJ9l5r85z5vlr_Goow" {
		t.Fatalf("SetupToken = %q", res.SetupToken)
	}
	if !res.AdoptedMode || res.Engine != "docker" {
		t.Fatalf("unexpected parsed result: %+v", res)
	}

	pr := &ProbeResult{}
	parseProbeOutput("UID=0\nOS=Debian GNU/Linux 13 (trixie)\nKERNEL=6.12.122\nRAM_MB=1024\nKMOD=0\nDOCKER=1\nCTRS=amnezia-awg,amnezia-xray\nHAWG=\nLEGACY=1\n", pr)
	if !pr.IsRoot || !pr.HasAmnezia || !pr.HasLegacyAWG || pr.RecommendedMode != "lite" || len(pr.DetectedDockerVPNs) != 2 || len(pr.DetectedHostVPNs) != 0 {
		t.Fatalf("unexpected probe parse: %+v", pr)
	}

	pr2 := &ProbeResult{}
	parseProbeOutput("UID=0\nOS=Debian GNU/Linux 13\nKERNEL=6.12.63+deb13-amd64\nKERNEL_HEADERS=0\nCANDIDATE_KERNEL=6.12.122-1\nRAM_MB=1024\nKMOD=0\nDOCKER=0\nCTRS=\nHAWG=\n", pr2)
	if pr2.KernelHeadersAvailable == nil || *pr2.KernelHeadersAvailable || pr2.CandidateKernel != "6.12.122-1" || pr2.RecommendedMode != "userspace" {
		t.Fatalf("expected userspace recommendation on missing headers, got: %+v", pr2)
	}

	prXray := &ProbeResult{}
	parseProbeOutput("UID=0\nOS=Debian GNU/Linux 13\nKERNEL=6.12.122\nRAM_MB=1024\nKMOD=0\nDOCKER=1\nCTRS=amnezia-xray\nHAWG=\nLEGACY=0\n", prXray)
	if !prXray.XrayOnly || prXray.RecommendedMode != "lite" || prXray.HasLegacyAWG {
		t.Fatalf("expected XrayOnly=true and lite mode, got: %+v", prXray)
	}

	cmd, err := BuildRemoteCommand(&InstallOptions{
		Role: "exit", Engine: "userspace", SetupAWG: true, AWGPort: 41234, AWGI1: "quic", Harden: true,
	})
	if err != nil {
		t.Fatalf("BuildRemoteCommand turnkey: %v", err)
	}
	for _, want := range []string{"--non-interactive", "--role exit", "--engine userspace", "--setup-awg", "--port 41234", "--i1 quic", "--harden"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected %q in command:\n%s", want, cmd)
		}
	}

	agentCmd, err := BuildRemoteCommand(&InstallOptions{
		AgentOnly: true, CPURL: "https://198.51.100.1:8443", AgentToken: "tok_abc12345",
	})
	if err != nil {
		t.Fatalf("BuildRemoteCommand agent-only: %v", err)
	}
	if !strings.Contains(agentCmd, "--agent-only --cp-url https://198.51.100.1:8443 --token tok_abc12345") {
		t.Fatalf("unexpected agent-only cmd:\n%s", agentCmd)
	}
	if _, err := BuildRemoteCommand(&InstallOptions{AgentOnly: true, CPURL: "https://evil;rm -rf /", AgentToken: "tok_abc12345"}); err == nil {
		t.Fatal("expected shell injection in CPURL to be rejected")
	}
}

func TestCredentialsWipeZeroesBuffers(t *testing.T) {
	t.Parallel()

	pass := []byte("super-secret-pass")
	key := []byte("-----BEGIN OPENSSH PRIVATE KEY-----")
	creds := &Credentials{Password: pass, PrivateKey: key}
	creds.Wipe()

	for i, b := range pass {
		if b != 0 {
			t.Fatalf("password byte %d was not zeroed", i)
		}
	}
	for i, b := range key {
		if b != 0 {
			t.Fatalf("key byte %d was not zeroed", i)
		}
	}
}

type directDialer struct{}

func (directDialer) Dial(network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(context.Background(), network, addr)
}

func TestLocalTunnelRoundTrip(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	echoLn, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()

	go func() {
		conn, acceptErr := echoLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
	}()

	tun, err := StartTunnel(context.Background(), directDialer{}, "127.0.0.1:0", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()

	var d net.Dialer
	c, err := d.DialContext(context.Background(), "tcp", tun.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	want := "hello-nezia-tunnel"
	if _, err = c.Write([]byte(want)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want))
	if _, err = io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != want {
		t.Fatalf("echoed %q, want %q", string(buf), want)
	}
}

func TestParseProbeInstalledNeziaAndUpdate(t *testing.T) {
	t.Parallel()

	raw := strings.Join([]string{
		"UID=0",
		"OS=Debian GNU/Linux 13 (trixie)",
		"KERNEL=6.12.122+deb13-amd64",
		"RAM_MB=1024",
		"KMOD=1",
		"DOCKER=0",
		"CTRS=",
		"HAWG=awg-31",
		"LEGACY=0",
		"NEZIA_VER=v2.0.0-rc.16",
		"PANEL_PORT=8000",
	}, "\n")

	res := &ProbeResult{}
	parseProbeOutput(raw, res)
	if res.InstalledVersion != "v2.0.0-rc.16" {
		t.Fatalf("InstalledVersion = %q, want v2.0.0-rc.16", res.InstalledVersion)
	}
	if res.PanelPort != 8000 {
		t.Fatalf("PanelPort = %d, want 8000", res.PanelPort)
	}
	if BuildUpdateCommand(false) != "/usr/local/bin/nezia update" {
		t.Fatalf("unexpected non-sudo update cmd: %q", BuildUpdateCommand(false))
	}
	if BuildUpdateCommand(true) != "sudo /usr/local/bin/nezia update" {
		t.Fatalf("unexpected sudo update cmd: %q", BuildUpdateCommand(true))
	}
	if got := DetectUpdateStage("Verifying SHA-256 checksum"); got != "download" {
		t.Fatalf("DetectUpdateStage = %q, want download", got)
	}
	if got := DetectUpdateStage("Nezia updated and healthy"); got != "ready" {
		t.Fatalf("DetectUpdateStage = %q, want ready", got)
	}
	if got := DetectUpdateStage("✓ Upgraded /usr/local/bin/nezia to v1.6.2 (self-check passed)"); got != "ready" {
		t.Fatalf("DetectUpdateStage(Upgraded) = %q, want ready", got)
	}
}
