// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package protocol

import (
	"errors"
	"regexp"
	"strings"
)

const (
	GroupAdmin = "toastadmin"
	GroupSSH   = "toastssh"
	GroupSMB   = "toastsmb"
)

var AllowedGroups = map[string]bool{
	GroupAdmin: true,
	GroupSSH:   true,
	GroupSMB:   true,
}

type Action string

const (
	ActionStatus          Action = "status"
	ActionBootstrapAdmin  Action = "bootstrap_admin"
	ActionVerifyLogin     Action = "verify_login"
	ActionGetUser         Action = "get_user"
	ActionChangePassword  Action = "change_password"
	ActionEnroll2FA       Action = "enroll_2fa"
	ActionConfirm2FA      Action = "confirm_2fa"
	ActionDisable2FA      Action = "disable_2fa"
	ActionGet2FAStatus    Action = "get_2fa_status"
	ActionListOperators   Action = "list_operators"
	ActionCreateOperator  Action = "create_operator"
	ActionUpdateOperator  Action = "update_operator"
	ActionDeleteOperator  Action = "delete_operator"
	ActionUnlockOperator  Action = "unlock_operator"
	ActionRegisterGateway Action = "register_gateway"
)

type Request struct {
	Action      Action   `json:"action"`
	Username    string   `json:"username,omitempty"`
	Password    string   `json:"password,omitempty"`
	NewPassword string   `json:"new_password,omitempty"`
	OTP         string   `json:"otp,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	TargetURL   string   `json:"target_url,omitempty"`
}

type UserInfo struct {
	UID              int      `json:"uid"`
	GID              int      `json:"gid"`
	Username         string   `json:"username"`
	HomeDir          string   `json:"home_dir"`
	Shell            string   `json:"shell"`
	Groups           []string `json:"groups"`
	TwoFactorEnabled bool     `json:"two_factor_enabled"`
	Locked           bool     `json:"locked"`
	FailedAttempts   int      `json:"failed_attempts"`
}

type Response struct {
	OK               bool       `json:"ok"`
	Code             string     `json:"code,omitempty"`
	Error            string     `json:"error,omitempty"`
	Initialized      bool       `json:"initialized,omitempty"`
	MFARequired      bool       `json:"mfa_required,omitempty"`
	Authenticated    bool       `json:"authenticated,omitempty"`
	TwoFactorEnabled bool       `json:"two_factor_enabled,omitempty"`
	User             *UserInfo  `json:"user,omitempty"`
	Users            []UserInfo `json:"users,omitempty"`
	Secret           string     `json:"secret,omitempty"`
	EmergencyCodes   []string   `json:"emergency_codes,omitempty"`
}

var (
	usernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	otpRegex      = regexp.MustCompile(`^(\d{6}|\d{8})$`)
)

// ValidateUsername enforces strict Linux username syntax and rejects root.
func ValidateUsername(name string) error {
	if name == "" || name == "root" || !usernameRegex.MatchString(name) {
		return errors.New("invalid username")
	}
	return nil
}

// ValidateOTP checks that the OTP is a 6-digit TOTP or 8-digit backup code.
func ValidateOTP(code string) error {
	if !otpRegex.MatchString(strings.TrimSpace(code)) {
		return errors.New("invalid otp format")
	}
	return nil
}

// ValidatePassword ensures passwords are non-empty, meet minimum length, and contain no newlines.
func ValidatePassword(password string) error {
	if len(password) < 6 || len(password) > 128 {
		return errors.New("password must be between 6 and 128 characters")
	}
	if strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("password contains invalid characters")
	}
	return nil
}

// ValidateGroups ensures only the closed allowlist of toast* groups is accepted.
func ValidateGroups(groups []string) ([]string, error) {
	seen := make(map[string]bool, len(groups))
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if !AllowedGroups[g] {
			return nil, errors.New("unsupported group: " + g)
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}
