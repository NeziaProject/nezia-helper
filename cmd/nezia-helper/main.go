// Command nezia-helper is the one-shot local desktop installer for Nezia VPN
// (AmneziaWG 3.1 Mode A). It serves a loopback-only wizard, connects directly
// to the user's VDS over SSH, provisions Nezia, and wipes all SSH credentials
// from memory on exit (ADR-0009).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/NeziaProject/nezia-helper/internal/webui"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	os.Exit(realMain(logger))
}

func realMain(logger *slog.Logger) int {
	var (
		port        int
		noOpen      bool
		showVersion bool
	)
	flag.IntVar(&port, "port", 0, "local loopback port for the setup wizard (0 = ephemeral)")
	flag.BoolVar(&noOpen, "no-open", false, "do not automatically launch the web browser")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		_, _ = fmt.Fprintf(os.Stdout, "nezia-helper %s (commit=%s date=%s)\n", version, commit, date)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := webui.New(version, logger, stop)
	if err != nil {
		logger.Error("initializing installer UI", "error", err)
		return 1
	}
	defer srv.Close()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		logger.Error("binding loopback listener", "error", err)
		return 1
	}

	_, boundPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		logger.Error("resolving bound port", "error", err)
		return 1
	}
	srv.SetAllowedPort(boundPort)
	if !noOpen {
		srv.StartIdleWatchdog(ctx, 2*time.Minute, 30*time.Minute)
	}

	wizardURL := "http://127.0.0.1:" + boundPort + "/?k=" + srv.Token()
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	logger.Info("nezia-helper wizard ready", "version", version, "addr", ln.Addr().String())
	_, _ = fmt.Fprintf(os.Stdout, "\nOpen in your browser: %s\nPress Ctrl+C (or click Finish in the UI) to wipe credentials and exit.\n\n", wizardURL)

	if !noOpen {
		if openErr := webui.OpenBrowser(ctx, wizardURL); openErr != nil {
			logger.Warn("could not launch browser automatically; open the URL above manually", "error", openErr)
		}
	}

	select {
	case <-ctx.Done():
	case serveErr := <-errCh:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("wizard HTTP server failed", "error", serveErr)
			return 1
		}
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	logger.Info("nezia-helper stopped; credentials wiped")
	return 0
}
