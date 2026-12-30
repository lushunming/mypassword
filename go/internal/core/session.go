package core

import (
	"sync"
	"time"
)

type UnlockType int

const (
	UnlockPassword UnlockType = iota
	UnlockOAuth
)

type Session struct {
	mu         sync.Mutex
	key        []byte
	unlockType UnlockType
	lastActive time.Time
	onLock     func()
}

func NewSession() *Session { return &Session{lastActive: time.Now()} }

func (s *Session) SetOnLock(callback func()) {
	s.mu.Lock()
	s.onLock = callback
	s.mu.Unlock()
}

func (s *Session) SetKey(unlockType UnlockType, key []byte) {
	s.mu.Lock()
	s.key = append([]byte(nil), key...)
	s.unlockType = unlockType
	s.lastActive = time.Now()
	s.mu.Unlock()
}

func (s *Session) Touch() {
	s.mu.Lock()
	s.lastActive = time.Now()
	s.mu.Unlock()
}

func (s *Session) UnlockType() (UnlockType, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unlockType, s.key != nil
}

func (s *Session) CheckLocked(autoLockMinutes int) bool {
	s.mu.Lock()
	justLocked := false
	if s.key == nil {
		s.mu.Unlock()
		return true
	}
	if autoLockMinutes > 0 && time.Since(s.lastActive) >= time.Duration(autoLockMinutes)*time.Minute {
		s.key = nil
		justLocked = true
	}
	callback := s.onLock
	s.mu.Unlock()
	if justLocked && callback != nil {
		callback()
	}
	return justLocked || s.IsLocked()
}

// GetKey returns a copy of the DEK when the vault is unlocked. A successful
// read counts as activity, matching Session.GetKey in the reference client.
func (s *Session) GetKey(autoLockMinutes int) []byte {
	if s.CheckLocked(autoLockMinutes) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key == nil {
		return nil
	}
	s.lastActive = time.Now()
	return append([]byte(nil), s.key...)
}

func (s *Session) Lock() {
	s.mu.Lock()
	s.key = nil
	callback := s.onLock
	s.mu.Unlock()
	if callback != nil {
		callback()
	}
}

func (s *Session) IsLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.key == nil
}
