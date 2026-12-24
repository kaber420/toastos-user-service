// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/coreos/go-systemd/daemon"
	"github.com/kaber420/toastnms-user-service/internal/broker"
)

var (
	version = "0.1.0"
	commit  = "private build"
	date    = "private build"
)

func main() {
	socketFlag := flag.String("s", "/run/toastnms/auth.sock", "unix socket path")
	runtimeFlag := flag.String("r", "/var/run/casaos", "casaos runtime path")
	versionFlag := flag.Bool("v", false, "print version")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("toast-authd v%s (%s %s)\n", version, commit, date)
		return
	}

	cfg := broker.DefaultConfig()
	cfg.SocketPath = *socketFlag
	cfg.RuntimePath = *runtimeFlag

	srv, err := broker.NewServer(cfg)
	if err != nil {
		log.Fatalf("toast-authd init failed: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = srv.Close()
		os.Exit(0)
	}()

	_, _ = daemon.SdNotify(false, daemon.SdNotifyReady)
	log.Printf("toast-authd listening on %s", cfg.SocketPath)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("toast-authd serve error: %v", err)
	}
}
