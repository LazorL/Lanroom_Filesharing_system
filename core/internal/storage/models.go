package storage

import (
	"errors"
	"time"
)

var (
	ErrNotFound          = errors.New("resource not found")
	ErrQuotaExceeded     = errors.New("room storage quota exceeded")
	ErrIntegrityMismatch = errors.New("blake3 integrity mismatch")
	ErrIncompleteChunks  = errors.New("not all upload chunks received")
	ErrInvalidChunk      = errors.New("invalid chunk index or size")
	ErrForbidden         = errors.New("operation forbidden")
)

const (
	DefaultRoomQuotaBytes int64         = 20 * 1024 * 1024 * 1024 // 20 GB
	DefaultRoomTTLHours   int           = 168                     // 7 days
	MaxRoomRetention      time.Duration = 7 * 24 * time.Hour      // Maximum 7-day room retention
	DefaultChunkSize      int64         = 4 * 1024 * 1024         // 4 MB
)

type Room struct {
	RoomID       string `json:"room_id"`
	DisplayName  string `json:"display_name"`
	PasswordHash string `json:"-"`
	E2EESalt     string `json:"e2ee_salt"`
	QuotaBytes   int64  `json:"quota_bytes"`
	TTLHours     int    `json:"ttl_hours"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

type Device struct {
	DeviceID   string `json:"device_id"`
	RoomID     string `json:"room_id"`
	DeviceName string `json:"device_name"`
	Platform   string `json:"platform"`
	SecretHash string `json:"-"`
	IsOwner    bool   `json:"is_owner"`
	Revoked    bool   `json:"revoked"`
	Online     bool   `json:"online"`
	LastSeenAt int64  `json:"last_seen_at"`
	CreatedAt  int64  `json:"created_at"`
}

type Item struct {
	ItemID         string `json:"item_id"`
	RoomID         string `json:"room_id"`
	DeviceID       string `json:"device_id"`
	DeviceName     string `json:"device_name,omitempty"`
	ItemType       string `json:"item_type"` // file | image | text
	Filename       string `json:"filename,omitempty"`
	TextContent    string `json:"text_content,omitempty"`
	MimeType       string `json:"mime_type,omitempty"`
	SizeBytes      int64  `json:"size_bytes"`
	Blake3Hash     string `json:"blake3_hash,omitempty"`
	StorageRelPath string `json:"-"`
	EncMeta        string `json:"enc_meta,omitempty"`
	Pinned         bool   `json:"pinned"`
	CreatedAt      int64  `json:"created_at"`
	ExpiresAt      *int64 `json:"expires_at,omitempty"`
}

type UploadSession struct {
	UploadID       string `json:"upload_id"`
	RoomID         string `json:"room_id"`
	DeviceID       string `json:"device_id"`
	Filename       string `json:"filename"`
	MimeType       string `json:"mime_type"`
	TotalSize      int64  `json:"total_size"`
	ChunkSize      int64  `json:"chunk_size"`
	TotalChunks    int    `json:"total_chunks"`
	ReceivedChunks []int  `json:"received_chunks"`
	ExpectedBlake3 string `json:"expected_blake3,omitempty"`
	EncMeta        string `json:"enc_meta,omitempty"`
	TempPath       string `json:"-"`
	UpdatedAt      int64  `json:"updated_at"`
}

type RoomQuota struct {
	ReservedBytes int64  `json:"reserved_bytes"`
	RoomID        string `json:"room_id"`
	UsedBytes     int64  `json:"used_bytes"`
	QuotaBytes    int64  `json:"quota_bytes"`
	ItemCount     int    `json:"item_count"`
}

// RoomMembershipQuery checks whether a saved room + device credential is still active or has been destroyed.
type RoomMembershipQuery struct {
	RoomID   string `json:"room_id"`
	DeviceID string `json:"device_id"`
}

// RoomMembershipStatus describes live room metadata for a valid Owner/Partner room, or Exists=false if destroyed.
type RoomMembershipStatus struct {
	RoomID      string `json:"room_id"`
	DeviceID    string `json:"device_id"`
	Exists      bool   `json:"exists"`
	DisplayName string `json:"display_name,omitempty"`
	IsOwner     bool   `json:"is_owner"`
	ItemCount   int    `json:"item_count"`
	UsedBytes   int64  `json:"used_bytes"`
	QuotaBytes  int64  `json:"quota_bytes,omitempty"`
	OnlineCount int    `json:"online_count"`
	CreatedAt   int64  `json:"created_at,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
}
