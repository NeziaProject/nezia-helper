package sshops

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ProbeResult captures non-sensitive facts discovered during the TOFU handshake.
type ProbeResult struct {
	Host                   string   `json:"host"`
	Port                   int      `json:"port"`
	KeyType                string   `json:"key_type"`
	Fingerprint            string   `json:"fingerprint"`
	OSPretty               string   `json:"os_pretty"`
	Kernel                 string   `json:"kernel"`
	CandidateKernel        string   `json:"candidate_kernel,omitempty"`
	KernelHeadersAvailable *bool    `json:"kernel_headers_available,omitempty"`
	RAMMB                  int      `json:"ram_mb"`
	HasAWGKmod             bool     `json:"has_awg_kmod"`
	HasDocker              bool     `json:"has_docker"`
	HasAmnezia             bool     `json:"has_amnezia"`
	HasLegacyAWG           bool     `json:"has_legacy_awg"`
	XrayOnly               bool     `json:"xray_only,omitempty"`
	InstalledVersion       string   `json:"installed_version,omitempty"`
	PanelPort              int      `json:"panel_port,omitempty"`
	DetectedVPNs           []string `json:"detected_vpns,omitempty"`
	DetectedDockerVPNs     []string `json:"detected_docker_vpns,omitempty"`
	DetectedHostVPNs       []string `json:"detected_host_vpns,omitempty"`
	RecommendedMode        string   `json:"recommended_mode"` // "lite" | "host-merge" | "userspace" | "native"
	IsRoot                 bool     `json:"is_root"`
}

const probeRemoteScript = `
echo "UID=$(id -u)"
OS_VAL=$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-Linux}" || uname -sr)
echo "OS=${OS_VAL}"
echo "KERNEL=$(uname -r)"
echo "RAM_MB=$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
([ -d /sys/module/amneziawg ] || modprobe -n amneziawg 2>/dev/null) && echo "KMOD=1" || echo "KMOD=0"
if [ -d "/lib/modules/$(uname -r)/build" ]; then
  echo "KERNEL_HEADERS=1"
elif command -v apt-cache >/dev/null 2>&1; then
  if apt-cache show "linux-headers-$(uname -r)" >/dev/null 2>&1; then
    echo "KERNEL_HEADERS=1"
  else
    echo "KERNEL_HEADERS=0"
    CAND=$(apt-cache policy "linux-image-$(dpkg --print-architecture 2>/dev/null || echo amd64)" 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
    echo "CANDIDATE_KERNEL=${CAND}"
  fi
fi
command -v docker >/dev/null 2>&1 && echo "DOCKER=1" || echo "DOCKER=0"
CTRS=$(docker ps --format '{{.Names}}' 2>/dev/null | grep -E '^(amnezia-(awg|awg2|awg3|xray)|nezia-(awg|xray))$' | tr '\n' ',' | sed 's/,$//' || true)
echo "CTRS=${CTRS}"
HAWG=$(ls /etc/amnezia/amneziawg/*.conf /etc/wireguard/*.conf 2>/dev/null | xargs -r -n1 basename -s .conf | tr '\n' ',' | sed 's/,$//' || true)
echo "HAWG=${HAWG}"
LEG=0
if echo ",${CTRS}," | grep -q ',amnezia-awg,'; then LEG=1; fi
if echo ",${CTRS}," | grep -q ',amnezia-awg2,'; then
  docker exec amnezia-awg2 grep -q 'HeaderProtectionKey' /opt/amnezia/awg/awg0.conf 2>/dev/null || LEG=1
fi
for f in /etc/amnezia/amneziawg/*.conf; do
  [ -r "$f" ] || continue
  grep -q 'HeaderProtectionKey' "$f" 2>/dev/null || LEG=1
done
for f in /etc/wireguard/*.conf; do
  [ -r "$f" ] || continue
  LEG=1
done
echo "LEGACY=${LEG}"
NVER=""
if [ -x /usr/local/bin/nezia ]; then
  NVER=$(/usr/local/bin/nezia version 2>/dev/null | head -n1 | awk '{for(i=1;i<=NF;i++) if($i ~ /^v?[0-9]+\.[0-9]+/) {print $i; exit}}' || true)
  [ -n "$NVER" ] || NVER="installed"
fi
echo "NEZIA_VER=${NVER}"
PPORT=""
if [ -r /etc/nezia/serve.env ]; then
  PPORT=$(grep -E '^NEZIA_LOOPBACK_ADDR=' /etc/nezia/serve.env 2>/dev/null | grep -oE '127\.0\.0\.1:[0-9]{2,5}' | head -n1 | cut -d: -f2 || true)
fi
[ -n "$PPORT" ] || PPORT=$(systemctl cat nezia 2>/dev/null | grep -oE '127\.0\.0\.1:[0-9]{2,5}' | head -n1 | cut -d: -f2 || true)
[ -n "$PPORT" ] || PPORT="8443"
echo "PANEL_PORT=${PPORT}"
`

// Probe dials the VDS, captures its SHA-256 SSH host key fingerprint (TOFU),
// and inspects OS, kernel, RAM, and existing VPN installations without mutating the server.
func Probe(ctx context.Context, creds *Credentials) (*ProbeResult, error) {
	port := creds.Port
	if port == 0 {
		port = defaultSSHPort
	}
	user := strings.TrimSpace(creds.User)
	if user == "" {
		user = "root"
	}
	if err := ValidateConnectParams(creds.Host, port, user); err != nil {
		return nil, err
	}
	authMethods, err := buildAuthMethods(creds)
	if err != nil {
		return nil, err
	}

	var capturedKeyType, capturedFP string
	sshCfg := &ssh.ClientConfig{
		User: user,
		Auth: authMethods,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			capturedKeyType = key.Type()
			capturedFP = ssh.FingerprintSHA256(key)
			return nil
		},
		Timeout: dialTimeout,
	}

	client, err := dialContext(ctx, net.JoinHostPort(strings.TrimSpace(creds.Host), strconv.Itoa(port)), sshCfg)
	if err != nil {
		return nil, fmt.Errorf("SSH connection failed: %w", err)
	}
	defer func() { _ = client.Close() }()

	res := &ProbeResult{
		Host:            strings.TrimSpace(creds.Host),
		Port:            port,
		KeyType:         capturedKeyType,
		Fingerprint:     capturedFP,
		RecommendedMode: "native",
	}
	if out, runErr := runSingleCommand(client, probeRemoteScript); runErr == nil {
		parseProbeOutput(out, res)
	}
	return res, nil
}

func parseProbeOutput(out string, res *ProbeResult) {
	for raw := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "UID":
			res.IsRoot = v == "0"
		case "OS":
			res.OSPretty = v
		case "KERNEL":
			res.Kernel = v
		case "CANDIDATE_KERNEL":
			if v != "" && v != "(none)" {
				res.CandidateKernel = v
			}
		case "KERNEL_HEADERS":
			switch v {
			case "1":
				res.KernelHeadersAvailable = new(true)
			case "0":
				res.KernelHeadersAvailable = new(false)
			}
		case "RAM_MB":
			res.RAMMB, _ = strconv.Atoi(v)
		case "KMOD":
			res.HasAWGKmod = v == "1"
		case "DOCKER":
			res.HasDocker = v == "1"
		case "LEGACY":
			res.HasLegacyAWG = v == "1"
		case "NEZIA_VER":
			res.InstalledVersion = v
		case "PANEL_PORT":
			if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
				res.PanelPort = p
			}
		case "CTRS":
			res.DetectedDockerVPNs = appendCSV(res.DetectedDockerVPNs, v)
		case "HAWG":
			res.DetectedHostVPNs = appendCSV(res.DetectedHostVPNs, v)
		}
	}
	res.DetectedVPNs = append(append([]string(nil), res.DetectedDockerVPNs...), res.DetectedHostVPNs...)
	res.HasAmnezia = len(res.DetectedVPNs) > 0
	res.XrayOnly = len(res.DetectedDockerVPNs) > 0 && len(res.DetectedHostVPNs) == 0 && allContainXray(res.DetectedDockerVPNs)
	switch {
	case len(res.DetectedDockerVPNs) > 0:
		res.RecommendedMode = "lite"
	case len(res.DetectedHostVPNs) > 0:
		res.RecommendedMode = "host-merge"
	case !res.HasAWGKmod && res.KernelHeadersAvailable != nil && !*res.KernelHeadersAvailable:
		res.RecommendedMode = "userspace"
	default:
		res.RecommendedMode = "native"
	}
}

func appendCSV(dst []string, raw string) []string {
	for item := range strings.SplitSeq(raw, ",") {
		if t := strings.TrimSpace(item); t != "" {
			dst = append(dst, t)
		}
	}
	return dst
}

func allContainXray(items []string) bool {
	for _, s := range items {
		if !strings.Contains(strings.ToLower(s), "xray") {
			return false
		}
	}
	return true
}
