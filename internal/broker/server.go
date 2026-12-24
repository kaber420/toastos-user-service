// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package broker

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/kaber420/toastnms-user-service/internal/protocol"
	"golang.org/x/sys/unix"
)

const maxRequestBytes = 64 * 1024

type Config struct {
	SocketPath      string
	AllowedUID      int
	SocketGroupName string
	PwauthPath      string
	GoogleAuthPath  string
	FaillockPath    string
	UseraddPath     string
	UsermodPath     string
	UserdelPath     string
	GroupaddPath    string
	GpasswdPath     string
	ChpasswdPath    string
	SmbpasswdPath   string
	PasswdFile      string
	GroupFile       string
	RuntimePath     string
	UserDataDir     string
	LegacyDataDir   string
}

func DefaultConfig() Config {
	return Config{
		SocketPath:      "/run/toastnms/auth.sock",
		AllowedUID:      -1, // auto-resolve toastauth if present
		SocketGroupName: "toastauth",
		PwauthPath:      "/usr/sbin/pwauth",
		GoogleAuthPath:  "/usr/bin/google-authenticator",
		FaillockPath:    "/usr/bin/faillock",
		UseraddPath:     "/usr/sbin/useradd",
		UsermodPath:     "/usr/sbin/usermod",
		UserdelPath:     "/usr/sbin/userdel",
		GroupaddPath:    "/usr/sbin/groupadd",
		GpasswdPath:     "/usr/bin/gpasswd",
		ChpasswdPath:    "/usr/sbin/chpasswd",
		SmbpasswdPath:   "/usr/bin/smbpasswd",
		PasswdFile:      "/etc/passwd",
		GroupFile:       "/etc/group",
		RuntimePath:     "/var/run/casaos",
		UserDataDir:     "/var/lib/toastnms/user-service/users",
		LegacyDataDir:   "/var/lib/casaos/1",
	}
}

type Server struct {
	cfg        Config
	listener   net.Listener
	allowedUID uint32
	hasAllowed bool
	mu         sync.Mutex
	closed     bool
}

func NewServer(cfg Config) (*Server, error) {
	def := DefaultConfig()
	if cfg.SocketPath == "" {
		cfg.SocketPath = def.SocketPath
	}
	if cfg.PwauthPath == "" {
		cfg.PwauthPath = def.PwauthPath
	}
	if cfg.GoogleAuthPath == "" {
		cfg.GoogleAuthPath = def.GoogleAuthPath
	}
	if cfg.FaillockPath == "" {
		cfg.FaillockPath = def.FaillockPath
	}
	if cfg.UseraddPath == "" {
		cfg.UseraddPath = def.UseraddPath
	}
	if cfg.UsermodPath == "" {
		cfg.UsermodPath = def.UsermodPath
	}
	if cfg.UserdelPath == "" {
		cfg.UserdelPath = def.UserdelPath
	}
	if cfg.GroupaddPath == "" {
		cfg.GroupaddPath = def.GroupaddPath
	}
	if cfg.GpasswdPath == "" {
		cfg.GpasswdPath = def.GpasswdPath
	}
	if cfg.ChpasswdPath == "" {
		cfg.ChpasswdPath = def.ChpasswdPath
	}
	if cfg.SmbpasswdPath == "" {
		cfg.SmbpasswdPath = def.SmbpasswdPath
	}
	if cfg.PasswdFile == "" {
		cfg.PasswdFile = def.PasswdFile
	}
	if cfg.GroupFile == "" {
		cfg.GroupFile = def.GroupFile
	}
	if cfg.RuntimePath == "" {
		cfg.RuntimePath = def.RuntimePath
	}
	if cfg.UserDataDir == "" {
		cfg.UserDataDir = def.UserDataDir
	}
	if cfg.LegacyDataDir == "" {
		cfg.LegacyDataDir = def.LegacyDataDir
	}

	s := &Server{cfg: cfg}
	if cfg.AllowedUID >= 0 {
		s.allowedUID = uint32(cfg.AllowedUID)
		s.hasAllowed = true
	} else if cfg.SocketGroupName != "" {
		if u, err := user.Lookup(cfg.SocketGroupName); err == nil {
			if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				s.allowedUID = uint32(uid)
				s.hasAllowed = true
			}
		}
	}

	if err := s.EnsureGroups(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) ListenAndServe() error {
	sockDir := filepath.Dir(s.cfg.SocketPath)
	if err := os.MkdirAll(sockDir, 0o750); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(s.cfg.SocketPath)

	ln, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen unix socket: %w", err)
	}

	if err := os.Chmod(s.cfg.SocketPath, 0o660); err != nil {
		_ = ln.Close()
		return err
	}
	if os.Geteuid() == 0 && s.cfg.SocketGroupName != "" {
		if grp, err := user.LookupGroup(s.cfg.SocketGroupName); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				_ = os.Chown(s.cfg.SocketPath, 0, gid)
				_ = os.Chown(sockDir, 0, gid)
			}
		}
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) verifyPeerCred(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket connection")
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}

	var ucred *unix.Ucred
	var credErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if ucred == nil {
		return errors.New("missing peer credentials")
	}

	if ucred.Uid == 0 {
		return nil
	}
	if s.hasAllowed && ucred.Uid == s.allowedUID {
		return nil
	}
	return fmt.Errorf("unauthorized peer uid %d", ucred.Uid)
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := s.verifyPeerCred(conn); err != nil {
		_ = writeResponse(conn, protocol.Response{OK: false, Code: "forbidden", Error: err.Error()})
		return
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxRequestBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_ = writeResponse(conn, protocol.Response{OK: false, Code: "bad_request", Error: "invalid request stream"})
		return
	}
	if len(line) == 0 {
		_ = writeResponse(conn, protocol.Response{OK: false, Code: "bad_request", Error: "empty request"})
		return
	}

	var req protocol.Request
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeResponse(conn, protocol.Response{OK: false, Code: "bad_request", Error: "invalid json"})
		return
	}

	resp := s.dispatch(req)
	_ = writeResponse(conn, resp)
}

func writeResponse(w io.Writer, resp protocol.Response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}
