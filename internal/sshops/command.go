package sshops

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// DefaultInstallScriptURL points to Nezia 2.0's verified GitHub OSS 1-command installer.
const DefaultInstallScriptURL = "https://raw.githubusercontent.com/NeziaProject/nezia/main/deploy/bootstrap/install.sh"

var (
	reDomain     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	reEndpoint   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}(:\d{1,5})?$`)
	reNodeName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reAgentToken = regexp.MustCompile(`^[A-Za-z0-9._-]{8,256}$`)
	reSafeURL    = regexp.MustCompile(`^https://[A-Za-z0-9./_-]+$`)
	reCPURL      = regexp.MustCompile(`^https?://[A-Za-z0-9.:/_-]+$`)
)

// InstallOptions controls flags passed to Nezia 2.0's `install.sh` / `nezia bootstrap`.
type InstallOptions struct {
	Domain           string
	Endpoint         string
	NodeName         string
	Role             string // standalone | entry | exit | relay
	Engine           string // auto | kernel | userspace | docker
	Lite             bool
	SafeMerge        bool
	SetupAWG         bool
	AWGPort          int
	AWGI1            string // auto | quic | dtls | dns | stun | none
	Harden           bool
	UpgradeKernel    bool
	AgentOnly        bool
	CPURL            string
	AgentToken       string
	UseSudo          bool
	InstallScriptURL string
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

	flags, err := buildValidatedFlags(opts)
	if err != nil {
		return "", err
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

func buildValidatedFlags(opts *InstallOptions) ([]string, error) {
	flags := []string{"--non-interactive"}
	if opts.AgentOnly {
		cpURL := strings.TrimSpace(opts.CPURL)
		tok := strings.TrimSpace(opts.AgentToken)
		if !reCPURL.MatchString(cpURL) {
			return nil, errors.New("invalid Control Plane URL (expected http:// or https://...)")
		}
		if !reAgentToken.MatchString(tok) {
			return nil, errors.New("invalid agent token format")
		}
		return append(flags, "--agent-only", "--cp-url", cpURL, "--token", tok), nil
	}

	if role := strings.ToLower(strings.TrimSpace(opts.Role)); role != "" {
		switch role {
		case "standalone", "entry", "exit", "relay":
			flags = append(flags, "--role", role)
		default:
			return nil, fmt.Errorf("invalid role %q", opts.Role)
		}
	}
	if eng := strings.ToLower(strings.TrimSpace(opts.Engine)); eng != "" {
		switch eng {
		case "auto", "kernel", "userspace", "docker":
			flags = append(flags, "--engine", eng)
		default:
			return nil, fmt.Errorf("invalid engine %q", opts.Engine)
		}
	}
	if opts.Lite {
		flags = append(flags, "--lite")
	} else if opts.SafeMerge {
		flags = append(flags, "--safe-merge")
	}
	if opts.SetupAWG {
		flags = append(flags, "--setup-awg")
		if opts.AWGPort != 0 {
			if opts.AWGPort != 443 && (opts.AWGPort < 1024 || opts.AWGPort > 65535) {
				return nil, errors.New("AWG UDP port must be 443 or between 1024 and 65535")
			}
			flags = append(flags, "--port", strconv.Itoa(opts.AWGPort))
		}
		if i1 := strings.ToLower(strings.TrimSpace(opts.AWGI1)); i1 != "" {
			switch i1 {
			case "auto", "quic", "dtls", "dns", "stun", "none":
				flags = append(flags, "--i1", i1)
			default:
				return nil, fmt.Errorf("invalid CPS I1 preset %q", opts.AWGI1)
			}
		}
		if opts.UpgradeKernel {
			flags = append(flags, "--upgrade-kernel")
		}
	}
	if opts.Harden {
		flags = append(flags, "--harden")
	}
	if d := strings.TrimSpace(opts.Domain); d != "" {
		if !reDomain.MatchString(d) {
			return nil, errors.New("invalid domain name (expected FQDN like vpn.example.com)")
		}
		flags = append(flags, "--domain", d)
	}
	if ep := strings.TrimSpace(opts.Endpoint); ep != "" {
		if !reEndpoint.MatchString(ep) {
			return nil, errors.New("invalid endpoint (expected host or host:port)")
		}
		flags = append(flags, "--endpoint", ep)
	}
	if nn := strings.TrimSpace(opts.NodeName); nn != "" {
		if !reNodeName.MatchString(nn) {
			return nil, errors.New("invalid node name (use letters, digits, '.', '-', '_')")
		}
		flags = append(flags, "--node-name", nn)
	}
	return flags, nil
}
