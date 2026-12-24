// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/coreos/go-systemd/daemon"
	"github.com/go-ini/ini"
	"github.com/kaber420/toastnms-user-service/internal/broker"
	"github.com/kaber420/toastnms-user-service/internal/protocol"
	"github.com/kaber420/toastnms-user-service/internal/server"
)

var (
	version = "0.1.0"
	commit  = "private build"
	date    = "private build"
)

func main() {
	configFlag := flag.String("c", "/etc/casaos/user-service.conf", "config file path")
	versionFlag := flag.Bool("v", false, "print version")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("v%s\n", version)
		return
	}

	println("git commit:", commit)
	println("build date:", date)

	socketPath := "/run/toastnms/auth.sock"
	stateDir := "/var/lib/toastnms/user-service"
	userDataDir := filepath.Join(stateDir, "users")

	if cfgFile, err := ini.Load(*configFlag); err == nil {
		if v := cfgFile.Section("app").Key("StateDir").String(); v != "" {
			stateDir = v
			userDataDir = filepath.Join(stateDir, "users")
		}
		if v := cfgFile.Section("app").Key("UserDataPath").String(); v != "" {
			userDataDir = v
		}
		if v := cfgFile.Section("auth").Key("SocketPath").String(); v != "" {
			socketPath = v
		}
	}

	srv, err := server.New(server.Config{
		SocketPath:  socketPath,
		StateDir:    stateDir,
		UserDataDir: userDataDir,
		Issuer:      "ToastOS",
	})
	if err != nil {
		log.Fatalf("user-service init failed: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}
	targetURL := "http://" + listener.Addr().String()

	client := broker.NewClient(socketPath)
	registered := false
	for i := 0; i < 15; i++ {
		resp, err := client.Call(protocol.Request{
			Action:    protocol.ActionRegisterGateway,
			TargetURL: targetURL,
		})
		if err == nil && resp.OK {
			registered = true
			break
		}
		time.Sleep(time.Second)
	}
	if !registered {
		log.Fatalf("failed to register routes at gateway via toast-authd")
	}

	_, _ = daemon.SdNotify(false, daemon.SdNotifyReady)
	log.Printf("toast-user-service listening on %s", listener.Addr().String())

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http serve failed: %v", err)
		os.Exit(1)
	}
}
