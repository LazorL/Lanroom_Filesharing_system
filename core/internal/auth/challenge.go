package auth

import (
	"sync"
	"time"

	"lanroom/core/internal/crypto"
)

type challengeEntry struct {
	deviceID  string
	challenge string
	expiresAt time.Time
}

type ticketEntry struct {
	itemID        string
	roomID        string
	clientIP      string
	expiresAt     time.Time
	fullConsumed  bool
	streamAllowed bool
}

// EphemeralStore manages 30s one-time challenges, 30s IP-bound download tickets, and 5-minute anti-replay request nonces.
type EphemeralStore struct {
	mu         sync.Mutex
	challenges map[string]challengeEntry
	tickets    map[string]*ticketEntry
	reqNonces  map[string]time.Time
}

func NewEphemeralStore() *EphemeralStore {
	return &EphemeralStore{
		challenges: make(map[string]challengeEntry),
		tickets:    make(map[string]*ticketEntry),
		reqNonces:  make(map[string]time.Time),
	}
}

// UseRequestNonce records a per-request nonce and returns false if it has already been seen within its 5-minute window.
func (s *EphemeralStore) UseRequestNonce(scopedNonce string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqNonces) > 4096 {
		s.gcLocked(now)
	}
	if exp, seen := s.reqNonces[scopedNonce]; seen && now.Before(exp) {
		return false
	}
	// Accepted clocks may lead or lag by five minutes.
	s.reqNonces[scopedNonce] = now.Add(10 * time.Minute)
	return true
}

// CreateChallenge generates a 32-byte random hex challenge valid for 30 seconds for deviceID.
func (s *EphemeralStore) CreateChallenge(deviceID string) (string, error) {
	ch, err := crypto.RandomHex(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	s.challenges[deviceID+":"+ch] = challengeEntry{
		deviceID:  deviceID,
		challenge: ch,
		expiresAt: now.Add(30 * time.Second),
	}
	return ch, nil
}

// ConsumeChallenge atomically validates and deletes a one-time challenge for deviceID.
func (s *EphemeralStore) ConsumeChallenge(deviceID, challenge string) bool {
	if deviceID == "" || challenge == "" {
		return false
	}
	key := deviceID + ":" + challenge
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.challenges[key]
	if !ok {
		return false
	}
	delete(s.challenges, key)
	return !now.After(entry.expiresAt)
}

// CreateTicket issues a 30-second download ticket bound to itemID and clientIP.
func (s *EphemeralStore) CreateTicket(itemID, roomID, clientIP string, streamAllowed bool) (string, error) {
	tok, err := crypto.RandomHex(24)
	if err != nil {
		return "", err
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	s.tickets[tok] = &ticketEntry{
		itemID:        itemID,
		roomID:        roomID,
		clientIP:      clientIP,
		expiresAt:     now.Add(30 * time.Second),
		streamAllowed: streamAllowed,
	}
	return tok, nil
}

// ValidateTicket checks a download ticket for itemID and clientIP.
func (s *EphemeralStore) ValidateTicket(tok, itemID, clientIP string, isRange bool) (string, bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tickets[tok]
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		delete(s.tickets, tok)
		return "", false
	}
	if entry.itemID != itemID || (entry.clientIP != "" && clientIP != "" && entry.clientIP != clientIP) {
		return "", false
	}
	if !isRange && !entry.streamAllowed {
		if entry.fullConsumed {
			delete(s.tickets, tok)
			return "", false
		}
		entry.fullConsumed = true
		delete(s.tickets, tok)
		return entry.roomID, true
	}
	if entry.streamAllowed && isRange {
		if ext := now.Add(5 * time.Minute); ext.After(entry.expiresAt) {
			entry.expiresAt = ext
		}
	}
	return entry.roomID, true
}

// PurgeRoom removes all active tickets associated with a destroyed room.
func (s *EphemeralStore) PurgeRoom(roomID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.tickets {
		if v.roomID == roomID {
			delete(s.tickets, k)
		}
	}
}

func (s *EphemeralStore) gcLocked(now time.Time) {
	for k, v := range s.challenges {
		if now.After(v.expiresAt) {
			delete(s.challenges, k)
		}
	}
	for k, v := range s.tickets {
		if now.After(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
	for k, exp := range s.reqNonces {
		if now.After(exp) {
			delete(s.reqNonces, k)
		}
	}
}
