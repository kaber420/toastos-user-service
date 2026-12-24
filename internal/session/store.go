// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionExpired  = errors.New("session expired")
)

type Session struct {
	ID          string `json:"id"`
	UID         int    `json:"uid"`
	Username    string `json:"username"`
	RefreshHash string `json:"refresh_hash"`
	IP          string `json:"ip"`
	UserAgent   string `json:"user_agent"`
	CreatedAt   int64  `json:"created_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type PublicSession struct {
	ID         string `json:"id"`
	UID        int    `json:"uid"`
	Username   string `json:"username"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
	Current    bool   `json:"current"`
}

type Store struct {
	mu       sync.RWMutex
	filePath string
	sessions map[string]Session
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func NewStore(stateDir string) (*Store, error) {
	s := &Store{
		sessions: make(map[string]Session),
	}
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o750); err != nil {
			return nil, err
		}
		s.filePath = filepath.Join(stateDir, "sessions.json")
		if err := s.load(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) load() error {
	if s.filePath == "" {
		return nil
	}
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	var list []Session
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, sess := range list {
		if sess.ExpiresAt > now {
			s.sessions[sess.ID] = sess
		}
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.filePath == "" {
		return nil
	}
	list := make([]Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

func newSessionID() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Store) Create(uid int, username, refreshToken, ip, userAgent string, ttl time.Duration) (Session, error) {
	id, err := newSessionID()
	if err != nil {
		return Session{}, err
	}
	now := time.Now()
	sess := Session{
		ID:          id,
		UID:         uid,
		Username:    username,
		RefreshHash: HashToken(refreshToken),
		IP:          ip,
		UserAgent:   userAgent,
		CreatedAt:   now.Unix(),
		LastSeenAt:  now.Unix(),
		ExpiresAt:   now.Add(ttl).Unix(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now.Unix())
	s.sessions[id] = sess
	_ = s.saveLocked()
	return sess, nil
}

func (s *Store) GetByID(id string) (Session, bool) {
	now := time.Now().Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[id]
	if !ok || sess.ExpiresAt <= now {
		return Session{}, false
	}
	return sess, true
}

func (s *Store) ValidateAndRotateRefresh(oldRefreshToken, newRefreshToken string, ttl time.Duration) (Session, error) {
	oldHash := HashToken(oldRefreshToken)
	newHash := HashToken(newRefreshToken)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now.Unix())

	for id, sess := range s.sessions {
		if sess.RefreshHash == oldHash {
			if sess.ExpiresAt <= now.Unix() {
				delete(s.sessions, id)
				_ = s.saveLocked()
				return Session{}, ErrSessionExpired
			}
			sess.RefreshHash = newHash
			sess.LastSeenAt = now.Unix()
			sess.ExpiresAt = now.Add(ttl).Unix()
			s.sessions[id] = sess
			_ = s.saveLocked()
			return sess, nil
		}
	}
	return Session{}, ErrSessionNotFound
}

func (s *Store) List(username string, includeAll bool, currentID string) []PublicSession {
	now := time.Now().Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]PublicSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess.ExpiresAt <= now {
			continue
		}
		if !includeAll && sess.Username != username {
			continue
		}
		out = append(out, PublicSession{
			ID:         sess.ID,
			UID:        sess.UID,
			Username:   sess.Username,
			IP:         sess.IP,
			UserAgent:  sess.UserAgent,
			CreatedAt:  sess.CreatedAt,
			LastSeenAt: sess.LastSeenAt,
			ExpiresAt:  sess.ExpiresAt,
			Current:    sess.ID == currentID,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt > out[j].LastSeenAt
	})
	return out
}

func (s *Store) Revoke(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return false
	}
	delete(s.sessions, id)
	_ = s.saveLocked()
	return true
}

func (s *Store) RevokeAllForUser(username, exceptID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for id, sess := range s.sessions {
		if sess.Username == username && id != exceptID {
			delete(s.sessions, id)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
}

func (s *Store) pruneLocked(now int64) {
	for id, sess := range s.sessions {
		if sess.ExpiresAt <= now {
			delete(s.sessions, id)
		}
	}
}
