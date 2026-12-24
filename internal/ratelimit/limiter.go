// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type entry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
	failures int
	blocked  time.Time
}

// Limiter provides in-memory rate limiting per IP and backoff per IP+username.
type Limiter struct {
	mu      sync.Mutex
	entries map[string]*entry
	every   rate.Limit
	burst   int
}

func New(every time.Duration, burst int) *Limiter {
	return &Limiter{
		entries: make(map[string]*entry),
		every:   rate.Every(every),
		burst:   burst,
	}
}

func (l *Limiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.entries) > 2048 {
		for k, e := range l.entries {
			if now.Sub(e.lastSeen) > 30*time.Minute {
				delete(l.entries, k)
			}
		}
	}

	e, ok := l.entries[key]
	if !ok {
		e = &entry{
			limiter: rate.NewLimiter(l.every, l.burst),
		}
		l.entries[key] = e
	}
	e.lastSeen = now
	if !e.blocked.IsZero() && now.Before(e.blocked) {
		return false
	}
	return e.limiter.Allow()
}

func (l *Limiter) RecordFailure(key string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.entries[key]
	if !ok {
		e = &entry{
			limiter: rate.NewLimiter(l.every, l.burst),
		}
		l.entries[key] = e
	}
	e.lastSeen = now
	e.failures++
	if e.failures >= 5 {
		e.blocked = now.Add(2 * time.Minute)
	}
}

func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
