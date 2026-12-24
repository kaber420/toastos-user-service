// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/kaber420/toastnms-user-service/internal/broker"
	"github.com/kaber420/toastnms-user-service/internal/protocol"
	"github.com/stretchr/testify/require"
)

func testTOTPCode(secret string, now time.Time) string {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	normalized = strings.TrimRight(normalized, "=")
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}

func setupTestEnv(t *testing.T) (*Server, string) {
	t.Helper()
	tmp := t.TempDir()
	homeRoot := filepath.Join(tmp, "home")
	require.NoError(t, os.MkdirAll(filepath.Join(homeRoot, "alice"), 0o750))

	passwdFile := filepath.Join(tmp, "passwd")
	groupFile := filepath.Join(tmp, "group")

	require.NoError(t, os.WriteFile(passwdFile, []byte(fmt.Sprintf(
		"root:x:0:0:root:/root:/bin/bash\n"+
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
			"alice:x:1000:1000::%s/alice:/bin/bash\n",
		homeRoot,
	)), 0o644))

	require.NoError(t, os.WriteFile(groupFile, []byte(
		"root:x:0:\n"+
			"toastadmin:x:2001:\n"+
			"toastssh:x:2002:\n"+
			"toastsmb:x:2003:\n",
	), 0o644))

	binDir := filepath.Join(tmp, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))

	pwauthScript := filepath.Join(binDir, "pwauth")
	require.NoError(t, os.WriteFile(pwauthScript, []byte(fmt.Sprintf(`#!/bin/sh
IFS= read -r user
IFS= read -r pass
if [ "$user" = "alice" ]; then
  ga="%s/alice/.google_authenticator"
  if [ -f "$ga" ]; then
    code=$(printf "%%s" "$pass" | tail -c 6)
    base=$(printf "%%s" "$pass" | sed 's/.\{6\}$//')
    expected=$(cat "%s/expected_otp" 2>/dev/null || echo "")
    [ "$base" = "secret123" ] && [ "$code" = "$expected" ] && exit 0
    exit 1
  else
    [ "$pass" = "secret123" ] && exit 0
    exit 1
  fi
fi
exit 1
`, homeRoot, tmp)), 0o755))

	gaScript := filepath.Join(binDir, "google-authenticator")
	require.NoError(t, os.WriteFile(gaScript, []byte(`#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -s) shift; out="$1" ;;
  esac
  shift
done
cat > "$out" <<'EOF'
JBSWY3DPEHPK3PXP
" RATE_LIMIT 3 30
" TOTP_AUTH
12345678
87654321
EOF
`), 0o755))

	usermodScript := filepath.Join(binDir, "usermod")
	require.NoError(t, os.WriteFile(usermodScript, []byte(fmt.Sprintf(`#!/bin/sh
groups="$2"
user="$3"
IFS=','
for g in $groups; do
  sed -i "s/^\($g:x:[0-9]*:\)$/\1$user/; s/^\($g:x:[0-9]*:[^:].*\)$/\1,$user/" "%s"
done
`, groupFile)), 0o755))

	gpasswdScript := filepath.Join(binDir, "gpasswd")
	require.NoError(t, os.WriteFile(gpasswdScript, []byte("#!/bin/sh\nexit 0\n"), 0o755))

	faillockScript := filepath.Join(binDir, "faillock")
	require.NoError(t, os.WriteFile(faillockScript, []byte("#!/bin/sh\nexit 0\n"), 0o755))

	sockPath := filepath.Join(tmp, "auth.sock")
	bSrv, err := broker.NewServer(broker.Config{
		SocketPath:     sockPath,
		AllowedUID:     os.Getuid(),
		PwauthPath:     pwauthScript,
		GoogleAuthPath: gaScript,
		UsermodPath:    usermodScript,
		GpasswdPath:    gpasswdScript,
		FaillockPath:   faillockScript,
		PasswdFile:     passwdFile,
		GroupFile:      groupFile,
	})
	require.NoError(t, err)
	go func() { _ = bSrv.ListenAndServe() }()
	t.Cleanup(func() { _ = bSrv.Close() })

	for i := 0; i < 30; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	httpSrv, err := New(Config{
		SocketPath:  sockPath,
		StateDir:    filepath.Join(tmp, "state"),
		UserDataDir: filepath.Join(tmp, "userdata"),
		Issuer:      "ToastOS",
	})
	require.NoError(t, err)
	return httpSrv, tmp
}

func doJSON(t *testing.T, h http.Handler, method, path string, body interface{}, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSO_PeerCredRejectsUnauthorizedUID(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "auth.sock")
	srv, err := broker.NewServer(broker.Config{
		SocketPath: sockPath,
		AllowedUID: os.Getuid() + 1000,
		PasswdFile: "/etc/passwd",
		GroupFile:  "/etc/group",
	})
	require.NoError(t, err)
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()

	for i := 0; i < 30; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := broker.NewClient(sockPath)
	resp, err := client.Call(protocol.Request{Action: protocol.ActionStatus})
	require.NoError(t, err)
	require.False(t, resp.OK)
	require.Equal(t, "forbidden", resp.Code)
}

func TestAuthLifecycle_Bootstrap_2FA_Sessions_Guardrails(t *testing.T) {
	srv, tmp := setupTestEnv(t)
	h := srv.Handler()

	// 1. Uninitialized status -> key returned
	rec := doJSON(t, h, http.MethodGet, "/v1/users/status", nil, "")
	require.Equal(t, http.StatusOK, rec.Code)
	var statusResp struct {
		Data struct {
			Initialized bool   `json:"initialized"`
			Key         string `json:"key"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &statusResp))
	require.False(t, statusResp.Data.Initialized)
	require.NotEmpty(t, statusResp.Data.Key)

	// 2. Bootstrap first admin (alice)
	rec = doJSON(t, h, http.MethodPost, "/v1/users/register", map[string]string{
		"username": "alice",
		"password": "secret123",
		"key":      statusResp.Data.Key,
	}, "")
	require.Equal(t, http.StatusOK, rec.Code)

	// Subsequent register fails
	rec = doJSON(t, h, http.MethodPost, "/v1/users/register", map[string]string{
		"username": "bob",
		"password": "secret123",
		"key":      statusResp.Data.Key,
	}, "")
	require.NotEqual(t, http.StatusOK, rec.Code)

	// 3. Login without 2FA + JWKS validation
	rec = doJSON(t, h, http.MethodPost, "/v1/users/login", map[string]string{
		"username": "alice",
		"password": "secret123",
	}, "")
	require.Equal(t, http.StatusOK, rec.Code)

	var loginResp struct {
		Data struct {
			Token struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"token"`
			SessionID string `json:"session_id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &loginResp))
	require.NotEmpty(t, loginResp.Data.Token.AccessToken)
	require.NotEmpty(t, loginResp.Data.Token.RefreshToken)
	require.NotEmpty(t, loginResp.Data.SessionID)

	jwksRec := doJSON(t, h, http.MethodGet, "/.well-known/jwks.json", nil, "")
	require.Equal(t, http.StatusOK, jwksRec.Code)
	pubKey, err := jwt.PublicKeyFromJwksJSON(jwksRec.Body.Bytes())
	require.NoError(t, err)
	valid, claims, err := jwt.Validate(loginResp.Data.Token.AccessToken, func() (*ecdsa.PublicKey, error) {
		return pubKey, nil
	})
	require.NoError(t, err)
	require.True(t, valid)
	require.Equal(t, "alice", claims.Username)
	require.Equal(t, 1000, claims.ID)

	// Protected route requires token even on loopback (no localhost skipper)
	unauthRec := doJSON(t, h, http.MethodGet, "/v1/users/current", nil, "")
	require.Equal(t, http.StatusUnauthorized, unauthRec.Code)

	// 4. Enroll 2FA (pending must NOT block login before confirmation)
	enrollRec := doJSON(t, h, http.MethodPost, "/v1/users/2fa/enroll", nil, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusOK, enrollRec.Code)
	var enrollResp struct {
		Data struct {
			Secret         string   `json:"secret"`
			OTPAuthURI     string   `json:"otpauth_uri"`
			QRDataURL      string   `json:"qr_data_url"`
			EmergencyCodes []string `json:"emergency_codes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(enrollRec.Body.Bytes(), &enrollResp))
	require.Equal(t, "JBSWY3DPEHPK3PXP", enrollResp.Data.Secret)
	require.True(t, strings.HasPrefix(enrollResp.Data.QRDataURL, "data:image/png;base64,"))
	require.Len(t, enrollResp.Data.EmergencyCodes, 2)

	// Login still works without OTP while pending
	rec2 := doJSON(t, h, http.MethodPost, "/v1/users/login", map[string]string{
		"username": "alice",
		"password": "secret123",
	}, "")
	require.Equal(t, http.StatusOK, rec2.Code)

	// 5. Confirm 2FA with real RFC 6238 code
	otpCode := testTOTPCode(enrollResp.Data.Secret, time.Now())
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "expected_otp"), []byte(otpCode), 0o600))

	confirmRec := doJSON(t, h, http.MethodPost, "/v1/users/2fa/confirm", map[string]string{
		"code": otpCode,
	}, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusOK, confirmRec.Code)

	// Step 1 login without OTP returns 428 mfa_required
	step1Rec := doJSON(t, h, http.MethodPost, "/v1/users/login", map[string]string{
		"username": "alice",
		"password": "secret123",
	}, "")
	require.Equal(t, http.StatusPreconditionRequired, step1Rec.Code)

	// Step 2 login with OTP succeeds
	step2Rec := doJSON(t, h, http.MethodPost, "/v1/users/login", map[string]string{
		"username": "alice",
		"password": "secret123",
		"otp":      otpCode,
	}, "")
	require.Equal(t, http.StatusOK, step2Rec.Code)
	var login2Resp struct {
		Data struct {
			Token struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"token"`
			SessionID string `json:"session_id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(step2Rec.Body.Bytes(), &login2Resp))

	// 6. List sessions and revoke second session -> refresh fails
	sessRec := doJSON(t, h, http.MethodGet, "/v1/users/sessions", nil, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusOK, sessRec.Code)

	delSessRec := doJSON(t, h, http.MethodDelete, "/v1/users/sessions/"+login2Resp.Data.SessionID, nil, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusOK, delSessRec.Code)

	refreshFailRec := doJSON(t, h, http.MethodPost, "/v1/users/refresh", map[string]string{
		"refresh_token": login2Resp.Data.Token.RefreshToken,
	}, "")
	require.Equal(t, http.StatusUnauthorized, refreshFailRec.Code)

	// 7. Operator guardrails
	// Reject root
	rootRec := doJSON(t, h, http.MethodPost, "/v1/users/operators", map[string]interface{}{
		"username": "root",
		"password": "password123",
		"groups":   []string{"toastadmin"},
	}, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusBadRequest, rootRec.Code)

	// Reject sudo/docker groups
	sudoRec := doJSON(t, h, http.MethodPost, "/v1/users/operators", map[string]interface{}{
		"username": "bob",
		"password": "password123",
		"groups":   []string{"sudo", "docker"},
	}, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusBadRequest, sudoRec.Code)

	// Reject removing toastadmin from last admin
	lastAdminRec := doJSON(t, h, http.MethodPut, "/v1/users/operators/alice", map[string]interface{}{
		"groups": []string{"toastssh"},
	}, loginResp.Data.Token.AccessToken)
	require.Equal(t, http.StatusForbidden, lastAdminRec.Code)
}
