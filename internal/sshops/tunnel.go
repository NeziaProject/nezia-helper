package sshops

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const tunnelKeepaliveInterval = 25 * time.Second

// RemoteDialer is the narrow slice of *ssh.Client needed for local TCP forwarding.
type RemoteDialer interface {
	Dial(network, addr string) (net.Conn, error)
}

type keepaliveSender interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
}

// LocalTunnel forwards a loopback TCP port on the user's workstation through
// the active SSH connection to the VDS's loopback Caddy endpoint (127.0.0.1:8443).
type LocalTunnel struct {
	ln     net.Listener
	cancel context.CancelFunc
	wg     sync.WaitGroup
	addr   string
}

// StartTunnel binds preferredAddr (falling back to 127.0.0.1:0 if busy) and
// forwards accepted TCP connections to remoteAddr through dialer.
func StartTunnel(
	parentCtx context.Context,
	dialer RemoteDialer,
	preferredAddr, remoteAddr string,
) (*LocalTunnel, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(parentCtx, "tcp", preferredAddr)
	if err != nil {
		ln, err = lc.Listen(parentCtx, "tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("binding local tunnel port: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	t := &LocalTunnel{
		ln:     ln,
		cancel: cancel,
		addr:   ln.Addr().String(),
	}

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		<-ctx.Done()
		_ = ln.Close()
	}()

	if ka, ok := dialer.(keepaliveSender); ok {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			ticker := time.NewTicker(tunnelKeepaliveInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_, _, _ = ka.SendRequest("keepalive@openssh.com", true, nil)
				}
			}
		}()
	}

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		for {
			localConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			t.wg.Add(1)
			go func(c net.Conn) {
				defer t.wg.Done()
				proxyConn(ctx, c, dialer, remoteAddr)
			}(localConn)
		}
	}()

	return t, nil
}

// Addr returns the bound loopback address (e.g. "127.0.0.1:8443").
func (t *LocalTunnel) Addr() string {
	if t == nil {
		return ""
	}
	return t.addr
}

// Close stops accepting new connections, cancels active copies, and waits.
func (t *LocalTunnel) Close() error {
	if t == nil {
		return nil
	}
	t.cancel()
	err := t.ln.Close()
	t.wg.Wait()
	return err
}

func proxyConn(ctx context.Context, localConn net.Conn, dialer RemoteDialer, remoteAddr string) {
	defer func() { _ = localConn.Close() }()
	remoteConn, err := dialer.Dial("tcp", remoteAddr)
	if err != nil {
		return
	}
	defer func() { _ = remoteConn.Close() }()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = localConn.Close()
			_ = remoteConn.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remoteConn, localConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(localConn, remoteConn)
	}()
	wg.Wait()
	close(done)
}
