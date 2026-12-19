// Package sshops implements Zero-Trust one-shot SSH operations for nezia-helper:
// TOFU host-key probing, pinned dialing, credential wiping, Nezia 2.0 bootstrap,
// and an in-process temporary loopback tunnel for Day-1 Web Panel setup.
package sshops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHPort = 22
	dialTimeout    = 12 * time.Second
)

var (
	reHost = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	reUser = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Credentials holds ephemeral SSH authentication material strictly in RAM.
type Credentials struct {
	Host                string
	Port                int
	User                string
	Password            []byte
	PrivateKey          []byte
	Passphrase          []byte
	ExpectedFingerprint string
}

// Wipe zeroes sensitive authentication buffers in memory.
func (c *Credentials) Wipe() {
	if c == nil {
		return
	}
	clear(c.Password)
	clear(c.PrivateKey)
	clear(c.Passphrase)
	c.Password = nil
	c.PrivateKey = nil
	c.Passphrase = nil
}

// ValidateConnectParams checks host, port, and username before dialing.
func ValidateConnectParams(host string, port int, user string) error {
	h := strings.TrimSpace(host)
	if !reHost.MatchString(h) {
		return errors.New("invalid SSH host or IP address")
	}
	if port < 1 || port > 65535 {
		return errors.New("SSH port must be between 1 and 65535")
	}
	u := strings.TrimSpace(user)
	if !reUser.MatchString(u) {
		return errors.New("invalid SSH username")
	}
	return nil
}

// DialPinned opens an SSH client that fails closed unless the remote server's
// SHA-256 host key fingerprint matches creds.ExpectedFingerprint exactly.
func DialPinned(ctx context.Context, creds *Credentials) (*ssh.Client, error) {
	if strings.TrimSpace(creds.ExpectedFingerprint) == "" {
		return nil, errors.New("expected SSH host key fingerprint is required (run Probe first)")
	}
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

	wantFP := strings.TrimSpace(creds.ExpectedFingerprint)
	sshCfg := &ssh.ClientConfig{
		User: user,
		Auth: authMethods,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != wantFP {
				return fmt.Errorf("SSH host key mismatch: expected %s, got %s", wantFP, got)
			}
			return nil
		},
		Timeout: dialTimeout,
	}
	return dialContext(ctx, net.JoinHostPort(strings.TrimSpace(creds.Host), strconv.Itoa(port)), sshCfg)
}

func buildAuthMethods(creds *Credentials) ([]ssh.AuthMethod, error) {
	methods := make([]ssh.AuthMethod, 0, 2)
	if len(bytes.TrimSpace(creds.PrivateKey)) > 0 {
		var (
			signer ssh.Signer
			err    error
		)
		if len(creds.Passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(creds.PrivateKey, creds.Passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(creds.PrivateKey)
		}
		if err != nil {
			return nil, fmt.Errorf("parsing SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if len(creds.Password) > 0 {
		pass := string(creds.Password)
		methods = append(methods,
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pass
				}
				return answers, nil
			}),
		)
	}
	if len(methods) == 0 {
		return nil, errors.New("provide an SSH password or private key")
	}
	return methods, nil
}

func dialContext(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	dialer := &net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func runSingleCommand(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}
