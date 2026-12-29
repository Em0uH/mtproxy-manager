package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mtproxy-manager/internal/api"
	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/logger"
	"mtproxy-manager/internal/mtproto"
	"mtproxy-manager/internal/store"
)

func main() {
	dataDir := flag.String("data", "./data", "directory for state.json and Telegram cache")
	listenAddr := flag.String("listen", "0.0.0.0:8088", "web panel listen address (host:port)")
	adminUser := flag.String("admin-user", "admin", "initial admin username (used on first run or with --reset-admin)")
	adminPass := flag.String("admin-pass", "", "initial admin password (random strong password generated if empty)")
	resetAdmin := flag.Bool("reset-admin", false, "reset admin username/password in existing state.json and exit")
	publicIP := flag.String("public-ip", "", "override global server public IP/domain in tg:// links if unset")
	debug := flag.Bool("debug", false, "enable verbose debug logs")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mtproxy-mgr v%s\n", config.Version)
		return
	}

	lg := logger.New(500, *debug)

	st, generatedPass, err := store.Open(*dataDir, *adminUser, *adminPass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing store: %v\n", err)
		os.Exit(1)
	}

	if *resetAdmin {
		pass := *adminPass
		if pass == "" {
			key, gerr := config.GenerateSecretKey()
			if gerr != nil {
				fmt.Fprintf(os.Stderr, "Error generating password: %v\n", gerr)
				os.Exit(1)
			}
			pass = key[:16]
		}
		if err := st.UpdateAdmin(*adminUser, pass); err != nil {
			fmt.Fprintf(os.Stderr, "Error resetting admin: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Admin credentials reset:\n  Username: %s\n  Password: %s\n", *adminUser, pass)
		return
	}

	if *publicIP != "" {
		cur := st.GetSettings()
		if cur.ServerPublicIP == "" {
			cur.ServerPublicIP = *publicIP
			_ = st.UpdateSettings(cur)
		}
	}

	if generatedPass != "" {
		fmt.Println("====================================================")
		fmt.Println("  MTProto Manager — First Run Credentials")
		fmt.Printf("  Username: %s\n", st.AdminUsername())
		fmt.Printf("  Password: %s\n", generatedPass)
		fmt.Println("  (Save this password now and change it in Settings)")
		fmt.Println("====================================================")
	}

	tgCfg := mtproto.NewTGConfigManager(*dataDir)
	engine := mtproto.NewEngine(st, tgCfg, lg)
	engine.Start()

	srv := api.NewServer(st, engine, tgCfg, lg)
	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		lg.Info("panel", "MTProto Manager v%s listening on http://%s (data=%s)", config.Version, *listenAddr, *dataDir)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			lg.Error("panel", "HTTP server failed: %v", err)
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	lg.Info("panel", "shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	engine.Stop()
	lg.Info("panel", "stopped cleanly")
}
