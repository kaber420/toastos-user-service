// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package server

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/external"
	"github.com/IceWhaleTech/CasaOS-Common/utils/common_err"
	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/kaber420/toastnms-user-service/internal/broker"
	"github.com/kaber420/toastnms-user-service/internal/protocol"
	"github.com/kaber420/toastnms-user-service/internal/ratelimit"
	"github.com/kaber420/toastnms-user-service/internal/session"
	"github.com/kaber420/toastnms-user-service/internal/totp"
	"github.com/labstack/echo/v4"
	echo_middleware "github.com/labstack/echo/v4/middleware"
)

const (
	AccessTokenTTL  = 10 * time.Minute
	RefreshTokenTTL = 7 * 24 * time.Hour
	SessionCookie   = "toast_sid"
)

var customKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

type Config struct {
	SocketPath   string
	StateDir     string
	UserDataDir  string
	Issuer       string
	SkipRegister bool
}

type Server struct {
	cfg        Config
	broker     *broker.Client
	sessions   *session.Store
	limiter    *ratelimit.Limiter
	privateKey *ecdsa.PrivateKey
	publicKey  *ecdsa.PublicKey
	jwksJSON   []byte
	initMu     sync.Mutex
	initKeys   map[string]time.Time
}

type apiResult struct {
	Success int         `json:"success"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

func New(cfg Config) (*Server, error) {
	if cfg.Issuer == "" {
		cfg.Issuer = "ToastOS"
	}
	if cfg.UserDataDir == "" {
		cfg.UserDataDir = "/var/lib/toastnms/user-service/users"
	}
	if err := os.MkdirAll(cfg.UserDataDir, 0o750); err != nil {
		return nil, err
	}

	priv, pub, err := loadOrCreateECDSAKey(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	jwksJSON, err := jwt.GenerateJwksJSON(pub)
	if err != nil {
		return nil, err
	}

	sessStore, err := session.NewStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}

	return &Server{
		cfg:        cfg,
		broker:     broker.NewClient(cfg.SocketPath),
		sessions:   sessStore,
		limiter:    ratelimit.New(6*time.Second, 8),
		privateKey: priv,
		publicKey:  pub,
		jwksJSON:   jwksJSON,
		initKeys:   make(map[string]time.Time),
	}, nil
}

func loadOrCreateECDSAKey(stateDir string) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	if stateDir == "" {
		return jwt.GenerateKeyPair()
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, nil, err
	}
	keyPath := filepath.Join(stateDir, "jwt_ecdsa.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if priv, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return priv, &priv.PublicKey, nil
			}
		}
	}

	priv, pub, err := jwt.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, pemBytes, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func (s *Server) Handler() http.Handler {
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true

	e.Use(echo_middleware.CORSWithConfig(echo_middleware.CORSConfig{
		AllowOrigins:     []string{"*"},
		AllowMethods:     []string{echo.POST, echo.GET, echo.OPTIONS, echo.PUT, echo.DELETE},
		AllowHeaders:     []string{echo.HeaderAuthorization, echo.HeaderContentLength, echo.HeaderXCSRFToken, echo.HeaderContentType, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders, echo.HeaderAccessControlAllowMethods, echo.HeaderConnection, echo.HeaderOrigin, echo.HeaderXRequestedWith},
		ExposeHeaders:    []string{echo.HeaderContentLength, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders},
		MaxAge:           172800,
		AllowCredentials: true,
	}))
	e.Use(echo_middleware.Gzip())
	e.Use(echo_middleware.Recover())
	e.Use(echo_middleware.Logger())

	// Public endpoints
	e.GET("/"+jwt.JWKSPath, echo.WrapHandler(jwt.JWKSHandler(s.jwksJSON)))
	e.GET("/v1/users/status", s.handleStatus)
	e.POST("/v1/users/register", s.handleRegister)
	e.POST("/v1/users/login", s.handleLogin)
	e.POST("/v1/users/refresh", s.handleRefresh)
	e.GET("/v1/users/image", s.handleGetUserImage)

	// Protected /v1/users routes (NO localhost skipper)
	v1Users := e.Group("/v1/users")
	v1Users.Use(s.jwtMiddleware())
	{
		v1Users.POST("/logout", s.handleLogout)
		v1Users.GET("/current", s.handleGetCurrentUser)
		v1Users.PUT("/current", s.handlePutCurrentUser)
		v1Users.PUT("/current/password", s.handleChangePassword)

		v1Users.GET("/current/custom/:key", s.handleGetCustomConf)
		v1Users.POST("/current/custom/:key", s.handlePostCustomConf)
		v1Users.DELETE("/current/custom/:key", s.handleDeleteCustomConf)

		v1Users.GET("/avatar", s.handleGetAvatar)
		v1Users.PUT("/avatar", s.handlePutAvatar)

		v1Users.GET("/sessions", s.handleListSessions)
		v1Users.DELETE("/sessions/:id", s.handleRevokeSession)

		v1Users.GET("/2fa/status", s.handleGet2FAStatus)
		v1Users.POST("/2fa/enroll", s.handleEnroll2FA)
		v1Users.POST("/2fa/confirm", s.handleConfirm2FA)
		v1Users.POST("/2fa/disable", s.handleDisable2FA)

		v1Users.GET("/operators", s.handleListOperators)
		v1Users.POST("/operators", s.handleCreateOperator)
		v1Users.PUT("/operators/:username", s.handleUpdateOperator)
		v1Users.DELETE("/operators/:username", s.handleDeleteOperator)
		v1Users.POST("/operators/:username/unlock", s.handleUnlockOperator)
	}

	// Protected /v2/users routes (NO localhost skipper)
	v2Users := e.Group("/v2/users")
	v2Users.Use(s.jwtMiddleware())
	{
		v2Users.GET("/events", func(c echo.Context) error {
			return c.JSON(http.StatusOK, []interface{}{})
		})
		v2Users.DELETE("/event/:uuid", func(c echo.Context) error {
			return c.JSON(http.StatusOK, map[string]string{"uuid": c.Param("uuid")})
		})
	}

	return e
}

func (s *Server) jwtMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			token := strings.TrimSpace(c.Request().Header.Get(echo.HeaderAuthorization))
			if token == "" {
				token = strings.TrimSpace(c.QueryParam("token"))
			}
			token = strings.TrimPrefix(token, "Bearer ")
			if token == "" {
				return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.ERROR_AUTH_TOKEN, Message: "token is missing"})
			}

			valid, claims, err := jwt.Validate(token, func() (*ecdsa.PublicKey, error) {
				return s.publicKey, nil
			})
			if err != nil || !valid || !claims.VerifyIssuer("casaos", true) {
				return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.ERROR_AUTH_TOKEN, Message: "token is invalid"})
			}

			if sid := s.extractSessionID(c); sid != "" {
				sess, ok := s.sessions.GetByID(sid)
				if !ok || sess.Username != claims.Username {
					return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.ERROR_AUTH_TOKEN, Message: "session revoked"})
				}
			}

			c.Set("username", claims.Username)
			c.Set("uid", claims.ID)
			c.Request().Header.Set("user_id", strconv.Itoa(claims.ID))
			return next(c)
		}
	}
}

func (s *Server) extractSessionID(c echo.Context) string {
	if cookie, err := c.Cookie(SessionCookie); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return strings.TrimSpace(c.Request().Header.Get("X-Session-ID"))
}

func (s *Server) clientIP(c echo.Context) string {
	if xff := strings.TrimSpace(c.Request().Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
			return last
		}
	}
	host, _, err := net.SplitHostPort(c.Request().RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return c.Request().RemoteAddr
}

func (s *Server) handleStatus(c echo.Context) error {
	resp, err := s.broker.Call(protocol.Request{Action: protocol.ActionStatus})
	if err != nil || !resp.OK {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}

	data := map[string]interface{}{
		"initialized": resp.Initialized,
		"key":         "",
		"gpus":        0,
	}
	if !resp.Initialized {
		key := randomHex(16)
		s.initMu.Lock()
		s.initKeys[key] = time.Now().Add(30 * time.Minute)
		s.initMu.Unlock()
		data["key"] = key
	}
	if gpus, err := external.NvidiaGPUInfoList(); err == nil {
		data["gpus"] = len(gpus)
	}

	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    data,
	})
}

func (s *Server) handleRegister(c echo.Context) error {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Key      string `json:"key"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}

	s.initMu.Lock()
	exp, ok := s.initKeys[body.Key]
	if ok && time.Now().After(exp) {
		delete(s.initKeys, body.Key)
		ok = false
	}
	s.initMu.Unlock()
	if !ok {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.KEY_NOT_EXIST, Message: common_err.GetMsg(common_err.KEY_NOT_EXIST)})
	}

	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionBootstrapAdmin,
		Username: strings.TrimSpace(body.Username),
		Password: body.Password,
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "already_initialized" || resp.Code == "forbidden" {
			status = http.StatusForbidden
		} else if resp.Code == "auth_failed" {
			status = http.StatusUnauthorized
		}
		return c.JSON(status, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}

	s.initMu.Lock()
	delete(s.initKeys, body.Key)
	s.initMu.Unlock()

	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    toPublicUser(resp.User),
	})
}

func (s *Server) handleLogin(c echo.Context) error {
	ip := s.clientIP(c)
	if !s.limiter.Allow("ip:" + ip) {
		return c.JSON(http.StatusTooManyRequests, apiResult{
			Success: common_err.TOO_MANY_LOGIN_REQUESTS,
			Message: "Too many login attempts, please try again later",
		})
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		OTP      string `json:"otp"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}

	username := strings.TrimSpace(body.Username)
	if username == "" || body.Password == "" {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "username and password are required"})
	}
	userIPKey := "userip:" + ip + ":" + username
	if !s.limiter.Allow(userIPKey) {
		return c.JSON(http.StatusTooManyRequests, apiResult{
			Success: common_err.TOO_MANY_LOGIN_REQUESTS,
			Message: "Too many login attempts, please try again later",
		})
	}

	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionVerifyLogin,
		Username: username,
		Password: body.Password,
		OTP:      strings.TrimSpace(body.OTP),
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}

	if resp.OK && resp.MFARequired {
		return c.JSON(http.StatusPreconditionRequired, apiResult{
			Success: http.StatusPreconditionRequired,
			Message: "2FA code required",
			Data: map[string]interface{}{
				"mfa_required": true,
			},
		})
	}

	if !resp.OK || !resp.Authenticated || resp.User == nil {
		s.limiter.RecordFailure(userIPKey)
		if resp.Code == "account_locked" {
			return c.JSON(http.StatusTooManyRequests, apiResult{
				Success: common_err.TOO_MANY_LOGIN_REQUESTS,
				Message: "Account temporarily locked",
			})
		}
		return c.JSON(http.StatusUnauthorized, apiResult{
			Success: common_err.USER_NOT_EXIST_OR_PWD_INVALID,
			Message: "Invalid username, password, or verification code",
		})
	}

	s.limiter.Reset(userIPKey)

	accessToken, err := jwt.GenerateToken(resp.User.Username, s.privateKey, resp.User.UID, "casaos", AccessTokenTTL)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	refreshToken, err := jwt.GenerateToken(resp.User.Username, s.privateKey, resp.User.UID, "refresh", RefreshTokenTTL)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}

	sess, err := s.sessions.Create(resp.User.UID, resp.User.Username, refreshToken, ip, c.Request().UserAgent(), RefreshTokenTTL)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}

	s.setSessionCookie(c, sess.ID, RefreshTokenTTL)

	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"token": map[string]interface{}{
				"access_token":  accessToken,
				"refresh_token": refreshToken,
				"expires_at":    time.Now().Add(AccessTokenTTL).Unix(),
			},
			"user":       toPublicUser(resp.User),
			"session_id": sess.ID,
		},
	})
}

func (s *Server) handleRefresh(c echo.Context) error {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := c.Bind(&body); err != nil || strings.TrimSpace(body.RefreshToken) == "" {
		return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.VERIFICATION_FAILURE, Message: "refresh_token required"})
	}

	claims, err := jwt.ParseToken(body.RefreshToken, func() (*ecdsa.PublicKey, error) {
		return s.publicKey, nil
	})
	if err != nil || !claims.VerifyExpiresAt(time.Now(), true) || !claims.VerifyIssuer("refresh", true) {
		return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.VERIFICATION_FAILURE, Message: "invalid refresh token"})
	}

	userResp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionGetUser,
		Username: claims.Username,
	})
	if err != nil || !userResp.OK || userResp.User == nil || userResp.User.Locked || !hasGroup(userResp.User.Groups, protocol.GroupAdmin) {
		return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.VERIFICATION_FAILURE, Message: "account unavailable or locked"})
	}

	newAccess, err := jwt.GenerateToken(userResp.User.Username, s.privateKey, userResp.User.UID, "casaos", AccessTokenTTL)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	newRefresh, err := jwt.GenerateToken(userResp.User.Username, s.privateKey, userResp.User.UID, "refresh", RefreshTokenTTL)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}

	sess, err := s.sessions.ValidateAndRotateRefresh(body.RefreshToken, newRefresh, RefreshTokenTTL)
	if err != nil {
		return c.JSON(http.StatusUnauthorized, apiResult{Success: common_err.VERIFICATION_FAILURE, Message: "session revoked or expired"})
	}

	s.setSessionCookie(c, sess.ID, RefreshTokenTTL)

	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"access_token":  newAccess,
			"refresh_token": newRefresh,
			"expires_at":    time.Now().Add(AccessTokenTTL).Unix(),
		},
	})
}

func (s *Server) handleLogout(c echo.Context) error {
	if sid := s.extractSessionID(c); sid != "" {
		s.sessions.Revoke(sid)
	}
	s.setSessionCookie(c, "", -1)
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}

func (s *Server) handleGetCurrentUser(c echo.Context) error {
	username := c.Get("username").(string)
	resp, err := s.broker.Call(protocol.Request{Action: protocol.ActionGetUser, Username: username})
	if err != nil || !resp.OK || resp.User == nil {
		return c.JSON(http.StatusNotFound, apiResult{Success: common_err.USER_NOT_EXIST, Message: "user not found"})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    toPublicUser(resp.User),
	})
}

func (s *Server) handlePutCurrentUser(c echo.Context) error {
	return s.handleGetCurrentUser(c)
}

func (s *Server) handleChangePassword(c echo.Context) error {
	username := c.Get("username").(string)
	var body struct {
		OldPassword string `json:"old_password"`
		Password    string `json:"password"`
		OTP         string `json:"otp"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}
	if body.OldPassword == "" || body.Password == "" {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "old_password and password are required"})
	}

	resp, err := s.broker.Call(protocol.Request{
		Action:      protocol.ActionChangePassword,
		Username:    username,
		Password:    body.OldPassword,
		NewPassword: body.Password,
		OTP:         strings.TrimSpace(body.OTP),
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "auth_failed" || resp.Code == "mfa_required" {
			status = http.StatusUnauthorized
		}
		return c.JSON(status, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}

	s.sessions.RevokeAllForUser(username, s.extractSessionID(c))
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    toPublicUser(resp.User),
	})
}

func (s *Server) handleGetCustomConf(c echo.Context) error {
	key := c.Param("key")
	if !customKeyRegex.MatchString(key) || strings.Contains(key, "..") {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid key"})
	}
	uid := c.Get("uid").(int)
	filePath := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(uid), key+".json")
	data, err := os.ReadFile(filePath)
	if err != nil {
		return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: ""})
	}
	if json.Valid(data) {
		return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: json.RawMessage(data)})
	}
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: string(data)})
}

func (s *Server) handlePostCustomConf(c echo.Context) error {
	key := c.Param("key")
	if !customKeyRegex.MatchString(key) || strings.Contains(key, "..") {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid key"})
	}
	uid := c.Get("uid").(int)
	body, err := io.ReadAll(io.LimitReader(c.Request().Body, 1<<20))
	if err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "failed to read body"})
	}
	dir := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(uid))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	target := filepath.Join(dir, key+".json")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, body, 0o640); err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	if err := os.Rename(tmp, target); err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}

	if json.Valid(body) {
		return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: json.RawMessage(body)})
	}
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: string(body)})
}

func (s *Server) handleDeleteCustomConf(c echo.Context) error {
	key := c.Param("key")
	if !customKeyRegex.MatchString(key) || strings.Contains(key, "..") {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid key"})
	}
	uid := c.Get("uid").(int)
	target := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(uid), key+".json")
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}

func (s *Server) handlePutAvatar(c echo.Context) error {
	uid := c.Get("uid").(int)
	var body struct {
		File string `json:"file"`
	}
	if err := c.Bind(&body); err != nil || body.File == "" {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "file required"})
	}
	raw := body.File
	if idx := strings.Index(raw, ","); idx >= 0 {
		raw = raw[idx+1:]
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid base64 image"})
	}
	img, _, err := image.Decode(strings.NewReader(string(decoded)))
	if err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.NOT_IMAGE, Message: "invalid image"})
	}

	dir := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(uid))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	avatarPath := filepath.Join(dir, "avatar.png")
	tmpPath := avatarPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	_ = f.Close()
	if err := os.Rename(tmpPath, avatarPath); err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	return s.handleGetCurrentUser(c)
}

func (s *Server) handleGetAvatar(c echo.Context) error {
	uid := c.Get("uid").(int)
	avatarPath := filepath.Join(s.cfg.UserDataDir, strconv.Itoa(uid), "avatar.png")
	if _, err := os.Stat(avatarPath); err == nil {
		c.Response().Header().Set("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate")
		return c.File(avatarPath)
	}
	for _, fallback := range []string{"/usr/share/casaos/www/avatar.svg", "/var/lib/casaos/www/avatar.svg"} {
		if _, err := os.Stat(fallback); err == nil {
			return c.File(fallback)
		}
	}
	return c.NoContent(http.StatusNotFound)
}

func (s *Server) handleGetUserImage(c echo.Context) error {
	for _, fallback := range []string{"/usr/share/casaos/www/avatar.svg", "/var/lib/casaos/www/avatar.svg"} {
		if _, err := os.Stat(fallback); err == nil {
			return c.File(fallback)
		}
	}
	return c.NoContent(http.StatusNotFound)
}

func (s *Server) handleListSessions(c echo.Context) error {
	username := c.Get("username").(string)
	currentID := s.extractSessionID(c)
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    s.sessions.List(username, true, currentID),
	})
}

func (s *Server) handleRevokeSession(c echo.Context) error {
	id := c.Param("id")
	if id == "" || !s.sessions.Revoke(id) {
		return c.JSON(http.StatusNotFound, apiResult{Success: common_err.CLIENT_ERROR, Message: "session not found"})
	}
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}

func (s *Server) handleGet2FAStatus(c echo.Context) error {
	username := c.Get("username").(string)
	resp, err := s.broker.Call(protocol.Request{Action: protocol.ActionGet2FAStatus, Username: username})
	if err != nil || !resp.OK {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: "failed to query 2FA status"})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"enabled": resp.TwoFactorEnabled,
		},
	})
}

func (s *Server) handleEnroll2FA(c echo.Context) error {
	username := c.Get("username").(string)
	resp, err := s.broker.Call(protocol.Request{Action: protocol.ActionEnroll2FA, Username: username})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	uri := totp.BuildOTPAuthURI(username, s.cfg.Issuer, resp.Secret)
	qrDataURL, err := totp.GenerateQRDataURL(uri)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"secret":          resp.Secret,
			"otpauth_uri":     uri,
			"qr_data_url":     qrDataURL,
			"emergency_codes": resp.EmergencyCodes,
		},
	})
}

func (s *Server) handleConfirm2FA(c echo.Context) error {
	username := c.Get("username").(string)
	var body struct {
		Code string `json:"code"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}
	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionConfirm2FA,
		Username: username,
		OTP:      strings.TrimSpace(body.Code),
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"enabled": true,
		},
	})
}

func (s *Server) handleDisable2FA(c echo.Context) error {
	username := c.Get("username").(string)
	var body struct {
		Password string `json:"password"`
		OTP      string `json:"otp"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}
	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionDisable2FA,
		Username: username,
		Password: body.Password,
		OTP:      strings.TrimSpace(body.OTP),
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "auth_failed" || resp.Code == "mfa_required" {
			status = http.StatusUnauthorized
		}
		return c.JSON(status, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data: map[string]interface{}{
			"enabled": false,
		},
	})
}

func (s *Server) handleListOperators(c echo.Context) error {
	resp, err := s.broker.Call(protocol.Request{Action: protocol.ActionListOperators})
	if err != nil || !resp.OK {
		return c.JSON(http.StatusInternalServerError, apiResult{Success: common_err.SERVICE_ERROR, Message: "failed to list operators"})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    resp.Users,
	})
}

func (s *Server) handleCreateOperator(c echo.Context) error {
	var body struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		Groups   []string `json:"groups"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}
	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionCreateOperator,
		Username: strings.TrimSpace(body.Username),
		Password: body.Password,
		Groups:   body.Groups,
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    resp.User,
	})
}

func (s *Server) handleUpdateOperator(c echo.Context) error {
	username := c.Param("username")
	var body struct {
		Groups      []string `json:"groups"`
		NewPassword string   `json:"password"`
	}
	if err := c.Bind(&body); err != nil {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.INVALID_PARAMS, Message: "invalid request"})
	}
	resp, err := s.broker.Call(protocol.Request{
		Action:      protocol.ActionUpdateOperator,
		Username:    username,
		Groups:      body.Groups,
		NewPassword: body.NewPassword,
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "forbidden" {
			status = http.StatusForbidden
		} else if resp.Code == "not_found" {
			status = http.StatusNotFound
		}
		return c.JSON(status, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	if !hasGroup(resp.User.Groups, protocol.GroupAdmin) {
		s.sessions.RevokeAllForUser(username, "")
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    resp.User,
	})
}

func (s *Server) handleDeleteOperator(c echo.Context) error {
	username := c.Param("username")
	current := c.Get("username").(string)
	if username == current {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.CLIENT_ERROR, Message: "cannot delete active user"})
	}
	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionDeleteOperator,
		Username: username,
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "forbidden" {
			status = http.StatusForbidden
		} else if resp.Code == "not_found" {
			status = http.StatusNotFound
		}
		return c.JSON(status, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	s.sessions.RevokeAllForUser(username, "")
	return c.JSON(http.StatusOK, apiResult{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}

func (s *Server) handleUnlockOperator(c echo.Context) error {
	username := c.Param("username")
	resp, err := s.broker.Call(protocol.Request{
		Action:   protocol.ActionUnlockOperator,
		Username: username,
	})
	if err != nil {
		return c.JSON(http.StatusServiceUnavailable, apiResult{Success: common_err.SERVICE_ERROR, Message: "auth broker unavailable"})
	}
	if !resp.OK {
		return c.JSON(http.StatusBadRequest, apiResult{Success: common_err.CLIENT_ERROR, Message: resp.Error})
	}
	return c.JSON(http.StatusOK, apiResult{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    resp.User,
	})
}

func (s *Server) setSessionCookie(c echo.Context, sid string, ttl time.Duration) {
	isSecure := c.Request().TLS != nil || strings.EqualFold(c.Request().Header.Get("X-Forwarded-Proto"), "https")
	cookie := &http.Cookie{
		Name:     SessionCookie,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	}
	if ttl < 0 {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(0, 0)
	} else {
		cookie.MaxAge = int(ttl.Seconds())
		cookie.Expires = time.Now().Add(ttl)
	}
	c.SetCookie(cookie)
}

func toPublicUser(u *protocol.UserInfo) map[string]interface{} {
	if u == nil {
		return map[string]interface{}{}
	}
	return map[string]interface{}{
		"id":                 u.UID,
		"username":           u.Username,
		"role":               "admin",
		"nickname":           u.Username,
		"avatar":             "/v1/users/avatar",
		"groups":             u.Groups,
		"two_factor_enabled": u.TwoFactorEnabled,
	}
}

func hasGroup(groups []string, target string) bool {
	for _, g := range groups {
		if g == target {
			return true
		}
	}
	return false
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

var _ = errors.New
