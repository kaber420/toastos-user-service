// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package broker

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/external"
	"github.com/IceWhaleTech/CasaOS-Common/model"
	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/kaber420/toastnms-user-service/internal/protocol"
	"github.com/kaber420/toastnms-user-service/internal/totp"
)

type passwdEntry struct {
	Username string
	UID      int
	GID      int
	HomeDir  string
	Shell    string
}

var backupCodeRegex = regexp.MustCompile(`^\d{8}$`)

func (s *Server) EnsureGroups() error {
	if os.Geteuid() != 0 {
		return nil
	}
	for _, g := range []string{protocol.GroupAdmin, protocol.GroupSSH, protocol.GroupSMB} {
		if out, err := exec.Command(s.cfg.GroupaddPath, "-f", g).CombinedOutput(); err != nil {
			return fmt.Errorf("groupadd %s: %w (%s)", g, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (s *Server) dispatch(req protocol.Request) protocol.Response {
	switch req.Action {
	case protocol.ActionStatus:
		return s.handleStatus()
	case protocol.ActionBootstrapAdmin:
		return s.handleBootstrapAdmin(req)
	case protocol.ActionVerifyLogin:
		return s.handleVerifyLogin(req)
	case protocol.ActionGetUser:
		return s.handleGetUser(req.Username)
	case protocol.ActionChangePassword:
		return s.handleChangePassword(req)
	case protocol.ActionEnroll2FA:
		return s.handleEnroll2FA(req.Username)
	case protocol.ActionConfirm2FA:
		return s.handleConfirm2FA(req.Username, req.OTP)
	case protocol.ActionDisable2FA:
		return s.handleDisable2FA(req)
	case protocol.ActionGet2FAStatus:
		return s.handleGet2FAStatus(req.Username)
	case protocol.ActionListOperators:
		return s.handleListOperators()
	case protocol.ActionCreateOperator:
		return s.handleCreateOperator(req)
	case protocol.ActionUpdateOperator:
		return s.handleUpdateOperator(req)
	case protocol.ActionDeleteOperator:
		return s.handleDeleteOperator(req.Username)
	case protocol.ActionUnlockOperator:
		return s.handleUnlockOperator(req.Username)
	case protocol.ActionRegisterGateway:
		return s.handleRegisterGateway(req.TargetURL)
	default:
		return protocol.Response{OK: false, Code: "bad_request", Error: "unknown action"}
	}
}

func (s *Server) readPasswd() ([]passwdEntry, error) {
	data, err := os.ReadFile(s.cfg.PasswdFile)
	if err != nil {
		return nil, err
	}
	var entries []passwdEntry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		entries = append(entries, passwdEntry{
			Username: parts[0],
			UID:      uid,
			GID:      gid,
			HomeDir:  parts[5],
			Shell:    parts[6],
		})
	}
	return entries, scanner.Err()
}

func (s *Server) readToastGroups() (map[string][]string, map[int]string, error) {
	data, err := os.ReadFile(s.cfg.GroupFile)
	if err != nil {
		return nil, nil, err
	}
	userGroups := make(map[string][]string)
	gidToName := make(map[int]string)

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		grpName := parts[0]
		gid, err := strconv.Atoi(parts[2])
		if err == nil {
			gidToName[gid] = grpName
		}
		if !protocol.AllowedGroups[grpName] {
			continue
		}
		if parts[3] == "" {
			continue
		}
		for _, member := range strings.Split(parts[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				userGroups[member] = append(userGroups[member], grpName)
			}
		}
	}
	return userGroups, gidToName, scanner.Err()
}

func (s *Server) buildUserInfo(p passwdEntry, userGroups map[string][]string, gidToName map[int]string) protocol.UserInfo {
	seen := make(map[string]bool)
	var groups []string
	for _, g := range userGroups[p.Username] {
		if !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	if primary, ok := gidToName[p.GID]; ok && protocol.AllowedGroups[primary] && !seen[primary] {
		groups = append(groups, primary)
	}
	sort.Strings(groups)

	has2FA := false
	if p.HomeDir != "" {
		if _, err := os.Stat(filepath.Join(p.HomeDir, ".google_authenticator")); err == nil {
			has2FA = true
		}
	}
	locked, failed := s.queryFaillock(p.Username)

	return protocol.UserInfo{
		UID:              p.UID,
		GID:              p.GID,
		Username:         p.Username,
		HomeDir:          p.HomeDir,
		Shell:            p.Shell,
		Groups:           groups,
		TwoFactorEnabled: has2FA,
		Locked:           locked,
		FailedAttempts:   failed,
	}
}

func (s *Server) findUser(username string) (*protocol.UserInfo, error) {
	entries, err := s.readPasswd()
	if err != nil {
		return nil, err
	}
	userGroups, gidToName, err := s.readToastGroups()
	if err != nil {
		return nil, err
	}
	for _, p := range entries {
		if p.Username == username {
			info := s.buildUserInfo(p, userGroups, gidToName)
			return &info, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Server) countAdmins() (int, error) {
	entries, err := s.readPasswd()
	if err != nil {
		return 0, err
	}
	userGroups, gidToName, err := s.readToastGroups()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, p := range entries {
		if p.UID < 1000 || p.UID >= 65534 {
			continue
		}
		info := s.buildUserInfo(p, userGroups, gidToName)
		if hasGroup(info.Groups, protocol.GroupAdmin) {
			count++
		}
	}
	return count, nil
}

func hasGroup(groups []string, target string) bool {
	for _, g := range groups {
		if g == target {
			return true
		}
	}
	return false
}

func hasAnyToastGroup(groups []string) bool {
	for _, g := range groups {
		if protocol.AllowedGroups[g] {
			return true
		}
	}
	return false
}

func (s *Server) handleStatus() protocol.Response {
	admins, err := s.countAdmins()
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	return protocol.Response{
		OK:          true,
		Initialized: admins > 0,
	}
}

func (s *Server) handleBootstrapAdmin(req protocol.Request) protocol.Response {
	if err := protocol.ValidateUsername(req.Username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	if err := protocol.ValidatePassword(req.Password); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}

	admins, err := s.countAdmins()
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	if admins > 0 {
		return protocol.Response{OK: false, Code: "already_initialized", Error: "system already initialized"}
	}

	existing, err := s.findUser(req.Username)
	if err == nil {
		if existing.UID < 1000 || existing.UID >= 65534 {
			return protocol.Response{OK: false, Code: "forbidden", Error: "system account cannot be used"}
		}
		if out, err := exec.Command(s.cfg.UsermodPath, "-aG", strings.Join([]string{protocol.GroupAdmin, protocol.GroupSSH, protocol.GroupSMB}, ","), req.Username).CombinedOutput(); err != nil {
			return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("usermod failed: %s", strings.TrimSpace(string(out)))}
		}
		if err := s.runPwauth(req.Username, req.Password); err != nil {
			_ = exec.Command(s.cfg.GpasswdPath, "-d", req.Username, protocol.GroupAdmin).Run()
			_ = exec.Command(s.cfg.GpasswdPath, "-d", req.Username, protocol.GroupSSH).Run()
			_ = exec.Command(s.cfg.GpasswdPath, "-d", req.Username, protocol.GroupSMB).Run()
			return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid existing Linux user password"}
		}
		info, _ := s.findUser(req.Username)
		return protocol.Response{OK: true, Initialized: true, User: info}
	}

	if out, err := exec.Command(
		s.cfg.UseraddPath,
		"-m",
		"-s", "/bin/bash",
		"-G", strings.Join([]string{protocol.GroupAdmin, protocol.GroupSSH, protocol.GroupSMB}, ","),
		req.Username,
	).CombinedOutput(); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("useradd failed: %s", strings.TrimSpace(string(out)))}
	}
	if err := s.setLinuxPassword(req.Username, req.Password); err != nil {
		_ = exec.Command(s.cfg.UserdelPath, "-r", req.Username).Run()
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	_ = s.syncSmbPassword(req.Username, req.Password)

	info, err := s.findUser(req.Username)
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	return protocol.Response{OK: true, Initialized: true, User: info}
}

func (s *Server) handleVerifyLogin(req protocol.Request) protocol.Response {
	if err := protocol.ValidateUsername(req.Username); err != nil {
		time.Sleep(150 * time.Millisecond)
		return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid credentials"}
	}
	if req.Password == "" || strings.ContainsAny(req.Password, "\r\n\x00") {
		time.Sleep(150 * time.Millisecond)
		return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid credentials"}
	}

	info, err := s.findUser(req.Username)
	if err != nil || info.UID < 1000 || info.UID >= 65534 || !hasGroup(info.Groups, protocol.GroupAdmin) {
		time.Sleep(150 * time.Millisecond)
		return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid credentials"}
	}
	if info.Locked {
		return protocol.Response{OK: false, Code: "account_locked", Error: "account temporarily locked"}
	}

	if info.TwoFactorEnabled && strings.TrimSpace(req.OTP) == "" {
		return protocol.Response{
			OK:          true,
			MFARequired: true,
			User:        info,
		}
	}

	secretInput := req.Password
	if info.TwoFactorEnabled {
		otp := strings.TrimSpace(req.OTP)
		if err := protocol.ValidateOTP(otp); err != nil {
			return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid credentials"}
		}
		secretInput = req.Password + otp
	}

	if err := s.runPwauth(req.Username, secretInput); err != nil {
		if locked, _ := s.queryFaillock(req.Username); locked {
			return protocol.Response{OK: false, Code: "account_locked", Error: "account temporarily locked"}
		}
		return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid credentials"}
	}

	return protocol.Response{
		OK:            true,
		Authenticated: true,
		User:          info,
	}
}

func (s *Server) runPwauth(username, secret string) error {
	payload := username + "\n" + secret + "\n"

	execPwauth := func(cred *syscall.Credential) (int, error) {
		cmd := exec.Command(s.cfg.PwauthPath)
		cmd.Stdin = strings.NewReader(payload)
		if cred != nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
		}
		err := cmd.Run()
		if err == nil {
			return 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), err
		}
		return -1, err
	}

	var cred *syscall.Credential
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(s.cfg.PwauthPath); err == nil && fi.Mode()&os.ModeSetuid != 0 {
			if u, err := user.Lookup("www-data"); err == nil {
				uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
				gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
				if err1 == nil && err2 == nil {
					cred = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
				}
			}
		}
	}

	code, err := execPwauth(cred)
	if err == nil {
		return nil
	}
	// STATUS_INT_USER (50) means pwauth rejected the caller UID; retry as root if we dropped to www-data.
	if cred != nil && code == 50 {
		if _, err2 := execPwauth(nil); err2 == nil {
			return nil
		}
	}
	return err
}

func (s *Server) handleGetUser(username string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	info, err := s.findUser(username)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "user not found"}
	}
	if info.UID < 1000 || info.UID >= 65534 {
		return protocol.Response{OK: false, Code: "forbidden", Error: "system account"}
	}
	return protocol.Response{OK: true, User: info}
}

func (s *Server) handleGet2FAStatus(username string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	info, err := s.findUser(username)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "user not found"}
	}
	return protocol.Response{
		OK:               true,
		TwoFactorEnabled: info.TwoFactorEnabled,
		User:             info,
	}
}

func (s *Server) handleEnroll2FA(username string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	info, err := s.findUser(username)
	if err != nil || info.UID < 1000 || !hasGroup(info.Groups, protocol.GroupAdmin) {
		return protocol.Response{OK: false, Code: "forbidden", Error: "user not eligible"}
	}
	if info.HomeDir == "" {
		return protocol.Response{OK: false, Code: "internal_error", Error: "user has no home directory"}
	}
	if err := os.MkdirAll(info.HomeDir, 0o750); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}

	pendingPath := filepath.Join(info.HomeDir, ".google_authenticator.pending")
	_ = os.Remove(pendingPath)

	out, err := exec.Command(
		s.cfg.GoogleAuthPath,
		"-t", "-d", "-f", "-C",
		"-r", "3", "-R", "30", "-w", "3",
		"-Q", "NONE",
		"-s", pendingPath,
	).CombinedOutput()
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("google-authenticator failed: %s", strings.TrimSpace(string(out)))}
	}
	_ = os.Chmod(pendingPath, 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(pendingPath, info.UID, info.GID)
	}

	secret, codes, err := parseGoogleAuthFile(pendingPath)
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	return protocol.Response{
		OK:             true,
		Secret:         secret,
		EmergencyCodes: codes,
		User:           info,
	}
}

func (s *Server) handleConfirm2FA(username, code string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return protocol.Response{OK: false, Code: "invalid_params", Error: "6-digit verification code required"}
	}
	info, err := s.findUser(username)
	if err != nil || info.UID < 1000 || !hasGroup(info.Groups, protocol.GroupAdmin) {
		return protocol.Response{OK: false, Code: "forbidden", Error: "user not eligible"}
	}

	pendingPath := filepath.Join(info.HomeDir, ".google_authenticator.pending")
	activePath := filepath.Join(info.HomeDir, ".google_authenticator")

	secret, _, err := parseGoogleAuthFile(pendingPath)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "no pending 2FA enrollment"}
	}
	if !totp.VerifyTOTP(secret, code, time.Now(), 1) {
		return protocol.Response{OK: false, Code: "auth_failed", Error: "invalid verification code"}
	}

	_ = os.Chmod(pendingPath, 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(pendingPath, info.UID, info.GID)
	}
	if err := os.Rename(pendingPath, activePath); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	updated, _ := s.findUser(username)
	return protocol.Response{OK: true, TwoFactorEnabled: true, User: updated}
}

func (s *Server) handleDisable2FA(req protocol.Request) protocol.Response {
	verify := s.handleVerifyLogin(protocol.Request{
		Action:   protocol.ActionVerifyLogin,
		Username: req.Username,
		Password: req.Password,
		OTP:      req.OTP,
	})
	if !verify.OK {
		return verify
	}
	if verify.MFARequired {
		return protocol.Response{OK: false, Code: "mfa_required", MFARequired: true, Error: "2FA code required"}
	}

	_ = os.Remove(filepath.Join(verify.User.HomeDir, ".google_authenticator"))
	_ = os.Remove(filepath.Join(verify.User.HomeDir, ".google_authenticator.pending"))
	updated, _ := s.findUser(req.Username)
	return protocol.Response{OK: true, TwoFactorEnabled: false, User: updated}
}

func (s *Server) handleChangePassword(req protocol.Request) protocol.Response {
	if err := protocol.ValidatePassword(req.NewPassword); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	verify := s.handleVerifyLogin(protocol.Request{
		Action:   protocol.ActionVerifyLogin,
		Username: req.Username,
		Password: req.Password,
		OTP:      req.OTP,
	})
	if !verify.OK {
		return verify
	}
	if verify.MFARequired {
		return protocol.Response{OK: false, Code: "mfa_required", MFARequired: true, Error: "2FA code required"}
	}

	if err := s.setLinuxPassword(req.Username, req.NewPassword); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	if hasGroup(verify.User.Groups, protocol.GroupSMB) {
		_ = s.syncSmbPassword(req.Username, req.NewPassword)
	}
	return protocol.Response{OK: true, User: verify.User}
}

func (s *Server) handleListOperators() protocol.Response {
	entries, err := s.readPasswd()
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	userGroups, gidToName, err := s.readToastGroups()
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	var ops []protocol.UserInfo
	for _, p := range entries {
		if p.UID < 1000 || p.UID >= 65534 {
			continue
		}
		info := s.buildUserInfo(p, userGroups, gidToName)
		if hasAnyToastGroup(info.Groups) {
			ops = append(ops, info)
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		return ops[i].UID < ops[j].UID
	})
	return protocol.Response{OK: true, Users: ops}
}

func (s *Server) handleCreateOperator(req protocol.Request) protocol.Response {
	if err := protocol.ValidateUsername(req.Username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	if err := protocol.ValidatePassword(req.Password); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	groups, err := protocol.ValidateGroups(req.Groups)
	if err != nil || len(groups) == 0 {
		return protocol.Response{OK: false, Code: "invalid_params", Error: "select at least one valid group"}
	}
	if _, err := s.findUser(req.Username); err == nil {
		return protocol.Response{OK: false, Code: "user_exists", Error: "user already exists"}
	}

	shell := "/usr/sbin/nologin"
	if hasGroup(groups, protocol.GroupSSH) {
		shell = "/bin/bash"
	}

	if out, err := exec.Command(
		s.cfg.UseraddPath,
		"-m",
		"-s", shell,
		"-G", strings.Join(groups, ","),
		req.Username,
	).CombinedOutput(); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("useradd failed: %s", strings.TrimSpace(string(out)))}
	}
	if err := s.setLinuxPassword(req.Username, req.Password); err != nil {
		_ = exec.Command(s.cfg.UserdelPath, "-r", req.Username).Run()
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	if hasGroup(groups, protocol.GroupSMB) {
		_ = s.syncSmbPassword(req.Username, req.Password)
	}
	info, err := s.findUser(req.Username)
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	return protocol.Response{OK: true, User: info}
}

func (s *Server) handleUpdateOperator(req protocol.Request) protocol.Response {
	if err := protocol.ValidateUsername(req.Username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	groups, err := protocol.ValidateGroups(req.Groups)
	if err != nil || len(groups) == 0 {
		return protocol.Response{OK: false, Code: "invalid_params", Error: "select at least one valid group"}
	}
	existing, err := s.findUser(req.Username)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "user not found"}
	}
	if existing.UID < 1000 || existing.UID >= 65534 || !hasAnyToastGroup(existing.Groups) {
		return protocol.Response{OK: false, Code: "forbidden", Error: "account is not managed by ToastOS"}
	}

	if hasGroup(existing.Groups, protocol.GroupAdmin) && !hasGroup(groups, protocol.GroupAdmin) {
		admins, err := s.countAdmins()
		if err != nil {
			return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
		}
		if admins <= 1 {
			return protocol.Response{OK: false, Code: "forbidden", Error: "cannot remove last toastadmin"}
		}
	}

	for _, g := range []string{protocol.GroupAdmin, protocol.GroupSSH, protocol.GroupSMB} {
		want := hasGroup(groups, g)
		have := hasGroup(existing.Groups, g)
		if want && !have {
			if out, err := exec.Command(s.cfg.GpasswdPath, "-a", req.Username, g).CombinedOutput(); err != nil {
				return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("gpasswd -a failed: %s", strings.TrimSpace(string(out)))}
			}
		} else if !want && have {
			if out, err := exec.Command(s.cfg.GpasswdPath, "-d", req.Username, g).CombinedOutput(); err != nil {
				return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("gpasswd -d failed: %s", strings.TrimSpace(string(out)))}
			}
		}
	}

	shell := "/usr/sbin/nologin"
	if hasGroup(groups, protocol.GroupSSH) {
		shell = "/bin/bash"
	}
	if out, err := exec.Command(s.cfg.UsermodPath, "-s", shell, req.Username).CombinedOutput(); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("usermod -s failed: %s", strings.TrimSpace(string(out)))}
	}

	if req.NewPassword != "" {
		if err := protocol.ValidatePassword(req.NewPassword); err != nil {
			return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
		}
		if err := s.setLinuxPassword(req.Username, req.NewPassword); err != nil {
			return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
		}
		if hasGroup(groups, protocol.GroupSMB) {
			_ = s.syncSmbPassword(req.Username, req.NewPassword)
		}
	}

	updated, err := s.findUser(req.Username)
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	return protocol.Response{OK: true, User: updated}
}

func (s *Server) handleDeleteOperator(username string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	existing, err := s.findUser(username)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "user not found"}
	}
	if existing.UID < 1000 || existing.UID >= 65534 || !hasAnyToastGroup(existing.Groups) {
		return protocol.Response{OK: false, Code: "forbidden", Error: "account is not managed by ToastOS"}
	}
	if hasGroup(existing.Groups, protocol.GroupAdmin) {
		admins, err := s.countAdmins()
		if err != nil {
			return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
		}
		if admins <= 1 {
			return protocol.Response{OK: false, Code: "forbidden", Error: "cannot delete last toastadmin"}
		}
	}
	if out, err := exec.Command(s.cfg.UserdelPath, "-r", username).CombinedOutput(); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("userdel failed: %s", strings.TrimSpace(string(out)))}
	}
	return protocol.Response{OK: true}
}

func (s *Server) handleUnlockOperator(username string) protocol.Response {
	if err := protocol.ValidateUsername(username); err != nil {
		return protocol.Response{OK: false, Code: "invalid_params", Error: err.Error()}
	}
	existing, err := s.findUser(username)
	if err != nil {
		return protocol.Response{OK: false, Code: "not_found", Error: "user not found"}
	}
	if existing.UID < 1000 || existing.UID >= 65534 || !hasAnyToastGroup(existing.Groups) {
		return protocol.Response{OK: false, Code: "forbidden", Error: "account is not managed by ToastOS"}
	}
	if out, err := exec.Command(s.cfg.FaillockPath, "--user", username, "--reset").CombinedOutput(); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: fmt.Sprintf("faillock reset failed: %s", strings.TrimSpace(string(out)))}
	}
	updated, _ := s.findUser(username)
	return protocol.Response{OK: true, User: updated}
}

func (s *Server) handleRegisterGateway(targetURL string) protocol.Response {
	if targetURL == "" {
		return protocol.Response{OK: false, Code: "invalid_params", Error: "target_url required"}
	}
	gw, err := external.NewManagementService(s.cfg.RuntimePath)
	if err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}

	apiPaths := []string{
		"/v1/users",
		"/v2/users",
		"/doc/v2/users",
		"/" + jwt.JWKSPath,
	}
	for _, p := range apiPaths {
		if err := gw.CreateRoute(&model.Route{
			Path:   p,
			Target: targetURL,
		}); err != nil {
			return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
		}
	}

	if err := os.MkdirAll(s.cfg.RuntimePath, 0o755); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	addrPath := filepath.Join(s.cfg.RuntimePath, external.UserServiceAddressFilename)
	tmpPath := addrPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(targetURL), 0o644); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}
	if err := os.Rename(tmpPath, addrPath); err != nil {
		return protocol.Response{OK: false, Code: "internal_error", Error: err.Error()}
	}

	s.migrateLegacyUserData()
	return protocol.Response{OK: true}
}

func (s *Server) migrateLegacyUserData() {
	if s.cfg.LegacyDataDir == "" || s.cfg.UserDataDir == "" {
		return
	}
	if _, err := os.Stat(s.cfg.LegacyDataDir); err != nil {
		return
	}
	resp := s.handleListOperators()
	if !resp.OK {
		return
	}
	var firstAdmin *protocol.UserInfo
	for i := range resp.Users {
		if hasGroup(resp.Users[i].Groups, protocol.GroupAdmin) {
			firstAdmin = &resp.Users[i]
			break
		}
	}
	if firstAdmin == nil {
		return
	}
	destDir := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(firstAdmin.UID))
	if _, err := os.Stat(destDir); err == nil {
		return
	}
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return
	}

	entries, err := os.ReadDir(s.cfg.LegacyDataDir)
	if err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if !strings.HasSuffix(name, ".json") && name != "avatar.png" {
				continue
			}
			_ = copyFile(filepath.Join(s.cfg.LegacyDataDir, name), filepath.Join(destDir, name), 0o640)
		}
	}
	if os.Geteuid() == 0 && s.cfg.SocketGroupName != "" {
		if u, err := user.Lookup(s.cfg.SocketGroupName); err == nil {
			uid, err1 := strconv.Atoi(u.Uid)
			gid, err2 := strconv.Atoi(u.Gid)
			if err1 == nil && err2 == nil {
				_ = os.Chown(destDir, uid, gid)
				if items, err := os.ReadDir(destDir); err == nil {
					for _, it := range items {
						_ = os.Chown(filepath.Join(destDir, it.Name()), uid, gid)
					}
				}
			}
		}
	}
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func (s *Server) setLinuxPassword(username, password string) error {
	cmd := exec.Command(s.cfg.ChpasswdPath)
	cmd.Stdin = strings.NewReader(username + ":" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("chpasswd failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Server) syncSmbPassword(username, password string) error {
	if _, err := os.Stat(s.cfg.SmbpasswdPath); err != nil {
		return nil
	}
	cmd := exec.Command(s.cfg.SmbpasswdPath, "-s", "-a", username)
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	return cmd.Run()
}

func (s *Server) queryFaillock(username string) (bool, int) {
	if _, err := os.Stat(s.cfg.FaillockPath); err != nil {
		return false, 0
	}
	out, err := exec.Command(s.cfg.FaillockPath, "--user", username).Output()
	if err != nil {
		return false, 0
	}
	// Count valid failure entries ("V" flag in final column of faillock output).
	failed := 0
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, username+":") || strings.HasPrefix(line, "When") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[len(fields)-1] == "V" {
			failed++
		}
	}
	return failed >= 5, failed
}

func parseGoogleAuthFile(path string) (string, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	var secret string
	var codes []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if secret == "" && !strings.HasPrefix(line, `"`) {
			secret = line
			continue
		}
		if backupCodeRegex.MatchString(line) {
			codes = append(codes, line)
		}
	}
	if secret == "" {
		return "", nil, errors.New("missing TOTP secret")
	}
	return secret, codes, nil
}
