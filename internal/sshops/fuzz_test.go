package sshops

import (
	"strings"
	"testing"
)

func FuzzParseProbeOutput(f *testing.F) {
	f.Add("UID=0\nOS=Debian GNU/Linux 13\nKERNEL=6.12.0\nRAM_MB=1024\nKMOD=1\nDOCKER=1\nCTRS=amnezia-awg2,amnezia-xray\nHAWG=awg0\nLEGACY=0\nNEZIA_VER=v1.7.0\nPANEL_PORT=8000\n")
	f.Add("UID=1000\nRAM_MB=notanumber\nPANEL_PORT=99999\nCTRS=,,,\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		res := &ProbeResult{}
		parseProbeOutput(raw, res)
		if res.RecommendedMode != "lite" && res.RecommendedMode != "native" {
			t.Fatalf("unexpected RecommendedMode: %q", res.RecommendedMode)
		}
		if res.PanelPort < 0 || res.PanelPort > 65535 {
			t.Fatalf("panel port out of bounds: %d", res.PanelPort)
		}
	})
}

func FuzzParseBootstrapOutput(f *testing.F) {
	f.Add("Dataplane engine detected: kernel (amneziawg DKMS)\nOne-time setup URL: https://vpn.example.test/setup?token=abcDEF_0123456789xyz\nvpn://test123\n")
	f.Add("Nezia Lite safe_merge=true\n/setup?token=short\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		res := ParseBootstrapOutput(raw)
		if res == nil {
			t.Fatal("ParseBootstrapOutput returned nil")
		}
		res.Wipe()
		if res.SetupToken != "" || res.PanelURL != "" || res.VpnURI != "" || res.HasConf {
			t.Fatal("Wipe failed to zero InstallResult fields")
		}
	})
}

func FuzzBuildRemoteCommand(f *testing.F) {
	f.Add("vpn.example.com", "198.51.100.10:51820", "nl-exit-1", "https://raw.githubusercontent.com/NeziaProject/nezia/main/deploy/bootstrap/install.sh", false, false)
	f.Add("bad;rm -rf /", "198.51.100.10", "node;id", "http://evil.test/x.sh", true, true)
	f.Add("", "", "", "", true, false)

	f.Fuzz(func(t *testing.T, domain, endpoint, nodeName, scriptURL string, lite, useSudo bool) {
		cmd, err := BuildRemoteCommand(&InstallOptions{
			Domain:           domain,
			Endpoint:         endpoint,
			NodeName:         nodeName,
			InstallScriptURL: scriptURL,
			Lite:             lite,
			UseSudo:          useSudo,
		})
		if err != nil {
			return
		}
		if strings.Contains(cmd, "rm -rf /") {
			t.Fatalf("unsafe command constructed: %s", cmd)
		}
		if !strings.Contains(cmd, "curl -fsSL 'https://") {
			t.Fatalf("command missing pinned https curl invocation: %s", cmd)
		}
	})
}

func FuzzValidateConnectParams(f *testing.F) {
	f.Add("198.51.100.10", 22, "root")
	f.Add("2001:db8::1", 5559, "admin-user")
	f.Add("host;id", 0, "root$(whoami)")

	f.Fuzz(func(_ *testing.T, host string, port int, user string) {
		_ = ValidateConnectParams(host, port, user)
	})
}
