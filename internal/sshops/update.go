package sshops

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

// BuildUpdateCommand constructs the non-interactive Nezia 2.0 self-update invocation.
func BuildUpdateCommand(useSudo bool) string {
	if useSudo {
		return "sudo /usr/local/bin/nezia update"
	}
	return "/usr/local/bin/nezia update"
}

// RunUpdate executes `nezia update` over the pinned SSH session and streams progress lines.
func RunUpdate(
	ctx context.Context,
	client *ssh.Client,
	useSudo bool,
	onEvent func(stage, line string),
) (*InstallResult, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("opening SSH session: %w", err)
	}
	defer func() { _ = sess.Close() }()

	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw

	if startErr := sess.Start(BuildUpdateCommand(useSudo)); startErr != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("starting remote update: %w", startErr)
	}

	waitCh := make(chan error, 1)
	go func() {
		wErr := sess.Wait()
		_ = pw.Close()
		waitCh <- wErr
	}()

	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if onEvent != nil {
			onEvent(DetectUpdateStage(line), line)
		}
	}
	_ = pr.Close()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return nil, ctx.Err()
	case wErr := <-waitCh:
		if wErr != nil {
			return nil, fmt.Errorf("remote update exited with error: %w", wErr)
		}
	}

	return &InstallResult{}, nil
}

// DetectUpdateStage maps `nezia update` output lines to UI progress stages.
func DetectUpdateStage(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "already up to date"), strings.Contains(low, "updated"), strings.Contains(low, "upgraded"), strings.Contains(low, "healthy"):
		return "ready"
	case strings.Contains(low, "restarting"), strings.Contains(low, "swapping"), strings.Contains(low, "installing"):
		return "bootstrap"
	case strings.Contains(low, "downloading"), strings.Contains(low, "sha-256"), strings.Contains(low, "checking"):
		return "download"
	default:
		return ""
	}
}
