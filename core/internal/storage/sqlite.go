package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS rooms (
    room_id       TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    e2ee_salt     TEXT NOT NULL,
    quota_bytes   INTEGER NOT NULL DEFAULT 21474836480,
    ttl_hours     INTEGER NOT NULL DEFAULT 168,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER
);

CREATE TABLE IF NOT EXISTS devices (
    device_id     TEXT PRIMARY KEY,
    room_id       TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    device_name   TEXT NOT NULL,
    platform      TEXT NOT NULL,
    secret_hash   TEXT NOT NULL,
    is_owner      INTEGER NOT NULL DEFAULT 0,
    revoked       INTEGER NOT NULL DEFAULT 0,
    last_seen_at  INTEGER NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS items (
    item_id         TEXT PRIMARY KEY,
    room_id         TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    device_id       TEXT NOT NULL REFERENCES devices(device_id),
    item_type       TEXT NOT NULL,
    filename        TEXT,
    text_content    TEXT,
    mime_type       TEXT,
    size_bytes      INTEGER NOT NULL DEFAULT 0,
    blake3_hash     TEXT,
    storage_relpath TEXT,
    enc_meta        TEXT,
    pinned          INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER
);
CREATE INDEX IF NOT EXISTS idx_items_room_time ON items(room_id, created_at DESC);

CREATE TABLE IF NOT EXISTS upload_sessions (
    upload_id       TEXT PRIMARY KEY,
    room_id         TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    device_id       TEXT NOT NULL,
    filename        TEXT NOT NULL,
    mime_type       TEXT NOT NULL,
    total_size      INTEGER NOT NULL,
    chunk_size      INTEGER NOT NULL,
    total_chunks    INTEGER NOT NULL,
    received_chunks TEXT NOT NULL,
    expected_blake3 TEXT,
    enc_meta        TEXT,
    temp_path       TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_room ON upload_sessions(room_id);
CREATE TRIGGER IF NOT EXISTS quota_guard_items BEFORE INSERT ON items
WHEN NEW.size_bytes > (SELECT quota_bytes FROM rooms WHERE room_id=NEW.room_id)
    - (SELECT COALESCE(SUM(size_bytes),0) FROM items WHERE room_id=NEW.room_id)
    - (SELECT COALESCE(SUM(total_size),0) FROM upload_sessions WHERE room_id=NEW.room_id)
BEGIN SELECT RAISE(ABORT,'room quota exceeded'); END;
CREATE TRIGGER IF NOT EXISTS quota_guard_upload_sessions BEFORE INSERT ON upload_sessions
WHEN NEW.total_size > (SELECT quota_bytes FROM rooms WHERE room_id=NEW.room_id)
    - (SELECT COALESCE(SUM(size_bytes),0) FROM items WHERE room_id=NEW.room_id)
    - (SELECT COALESCE(SUM(total_size),0) FROM upload_sessions WHERE room_id=NEW.room_id)
BEGIN SELECT RAISE(ABORT,'room quota exceeded'); END;

`

// Store encapsulates SQLite persistence and file blob storage on disk.
type Store struct {
	db          *sql.DB
	dataDir     string
	filesDir    string
	tmpDir      string
	writeMu     sync.Mutex
	uploadLocks sync.Map // map[uploadID]*sync.Mutex
	chunkSem    chan struct{}
	chunkLocks  [64]sync.Mutex
}

// NewStore opens/initializes the WAL-mode SQLite database and blob directories under dataDir.
func NewStore(dataDir string, maxConcurrentChunks int) (*Store, error) {
	filesDir := filepath.Join(dataDir, "files")
	tmpDir := filepath.Join(dataDir, "tmp")
	for _, d := range []string{dataDir, filesDir, tmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("create dir %s: %w", d, err)
		}
	}

	dbPath := filepath.Join(dataDir, "lanroom.db")
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	path := filepath.ToSlash(abs)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	dbURL := url.URL{Scheme: "file", Path: path}
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", dbURL.String())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)

	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", pragma, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	if maxConcurrentChunks <= 0 {
		maxConcurrentChunks = 16
	}
	st := &Store{
		db:       db,
		dataDir:  dataDir,
		filesDir: filesDir,
		tmpDir:   tmpDir,
		chunkSem: make(chan struct{}, maxConcurrentChunks),
	}
	if err := st.ensureMigrations(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

func (s *Store) ensureMigrations() error {
	rows, err := s.db.Query(`PRAGMA table_info(rooms)`)
	if err != nil {
		return err
	}
	hasExpiresAt := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil {
			if strings.EqualFold(name, "expires_at") {
				hasExpiresAt = true
			}
		}
	}
	rows.Close()

	if !hasExpiresAt {
		if _, err := s.db.Exec(`ALTER TABLE rooms ADD COLUMN expires_at INTEGER`); err != nil {
			return fmt.Errorf("alter rooms add expires_at: %w", err)
		}
	}
	defaultExp := time.Now().Add(MaxRoomRetention).UnixMilli()
	_, _ = s.db.Exec(`UPDATE rooms SET expires_at = ? WHERE expires_at IS NULL OR expires_at <= 0`, defaultExp)
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// FilesDir returns the root directory where finalized item blobs live.
func (s *Store) FilesDir() string {
	return s.filesDir
}

// ResolveItemPath safely resolves an item's relative storage path inside filesDir and guards against path traversal.
func (s *Store) ResolveItemPath(relPath string) (string, error) {
	if relPath == "" {
		return "", ErrNotFound
	}
	cleanBase := filepath.Clean(s.filesDir)
	full := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relPath)))
	rel, err := filepath.Rel(cleanBase, full)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", ErrForbidden
	}
	return full, nil
}

// GetRoom fetches an active room by room_id. If the room has exceeded its 7-day retention, it is immediately destroyed.
func (s *Store) GetRoom(roomID string) (*Room, error) {
	var r Room
	var exp sql.NullInt64
	err := s.db.QueryRow(`
		SELECT room_id, display_name, password_hash, e2ee_salt, quota_bytes, ttl_hours, created_at, expires_at
		FROM rooms WHERE room_id = ?`, roomID,
	).Scan(&r.RoomID, &r.DisplayName, &r.PasswordHash, &r.E2EESalt, &r.QuotaBytes, &r.TTLHours, &r.CreatedAt, &exp)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		r.ExpiresAt = exp.Int64
	}
	if r.ExpiresAt > 0 && time.Now().UnixMilli() >= r.ExpiresAt {
		_ = s.DestroyRoom(roomID)
		return nil, ErrNotFound
	}
	return &r, nil
}

// CreateRoom inserts a new room with a default 7-day retention deadline.
func (s *Store) CreateRoom(r *Room) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := time.Now()
	if r.QuotaBytes <= 0 {
		r.QuotaBytes = DefaultRoomQuotaBytes
	}
	if r.TTLHours <= 0 {
		r.TTLHours = DefaultRoomTTLHours
	}
	if r.CreatedAt == 0 {
		r.CreatedAt = now.UnixMilli()
	}
	maxExp := now.Add(MaxRoomRetention).UnixMilli()
	if r.ExpiresAt <= 0 || r.ExpiresAt > maxExp {
		r.ExpiresAt = maxExp
	}

	_, err := s.db.Exec(`
		INSERT INTO rooms (room_id, display_name, password_hash, e2ee_salt, quota_bytes, ttl_hours, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.RoomID, r.DisplayName, r.PasswordHash, r.E2EESalt, r.QuotaBytes, r.TTLHours, r.CreatedAt, r.ExpiresAt,
	)
	return err
}

// RefreshRoomRetention updates a room's expiration timestamp, strictly capped at 7 days from now.
func (s *Store) RefreshRoomRetention(roomID string, d time.Duration) (*Room, error) {
	if d <= 0 || d > MaxRoomRetention {
		d = MaxRoomRetention
	}
	newExp := time.Now().Add(d).UnixMilli()

	s.writeMu.Lock()
	res, err := s.db.Exec(`UPDATE rooms SET expires_at = ? WHERE room_id = ?`, newExp, roomID)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetRoom(roomID)
}

// DestroyRoom completely wipes a room: deletes all physical blobs, temp upload files, items, devices, and the room row itself.
func (s *Store) DestroyRoom(roomID string) error {
	if strings.TrimSpace(roomID) == "" {
		return ErrNotFound
	}

	// 1. Collect any incomplete upload temp paths for cleanup.
	var tempPaths []string
	var uploadIDs []string
	uRows, err := s.db.Query(`SELECT upload_id, temp_path FROM upload_sessions WHERE room_id = ?`, roomID)
	if err == nil {
		for uRows.Next() {
			var uid, tp string
			if uRows.Scan(&uid, &tp) == nil {
				uploadIDs = append(uploadIDs, uid)
				tempPaths = append(tempPaths, tp)
			}
		}
		uRows.Close()
	}

	// 2. Delete all SQLite records in dependency-safe order inside a single transaction.
	s.writeMu.Lock()
	tx, err := s.db.Begin()
	if err != nil {
		s.writeMu.Unlock()
		return err
	}
	_, _ = tx.Exec(`DELETE FROM upload_sessions WHERE room_id = ?`, roomID)
	_, _ = tx.Exec(`DELETE FROM items WHERE room_id = ?`, roomID)
	_, _ = tx.Exec(`DELETE FROM devices WHERE room_id = ?`, roomID)
	res, delErr := tx.Exec(`DELETE FROM rooms WHERE room_id = ?`, roomID)
	if delErr != nil {
		_ = tx.Rollback()
		s.writeMu.Unlock()
		return delErr
	}
	if cErr := tx.Commit(); cErr != nil {
		s.writeMu.Unlock()
		return cErr
	}
	s.writeMu.Unlock()

	// 3. Physically delete temp files and the entire <filesDir>/<roomID> blob folder.
	for _, tp := range tempPaths {
		_ = os.Remove(tp)
	}
	for _, uid := range uploadIDs {
		s.uploadLocks.Delete(uid)
	}
	if roomDir, rErr := s.ResolveItemPath(roomID); rErr == nil {
		_ = os.RemoveAll(roomDir)
	}

	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CheckRoomMemberships validates a batch of saved (room_id, device_id) pairs so clients can display active Owner/Partner rooms
// and immediately purge all local data for destroyed/expired/revoked rooms.
func (s *Store) CheckRoomMemberships(queries []RoomMembershipQuery) ([]RoomMembershipStatus, error) {
	nowMs := time.Now().UnixMilli()
	out := make([]RoomMembershipStatus, 0, len(queries))

	for _, q := range queries {
		rID := strings.TrimSpace(q.RoomID)
		dID := strings.TrimSpace(q.DeviceID)
		if rID == "" || dID == "" {
			continue
		}

		room, rErr := s.GetRoom(rID)
		if rErr != nil {
			if !errors.Is(rErr, ErrNotFound) {
				return nil, rErr
			}
			out = append(out, RoomMembershipStatus{RoomID: rID, DeviceID: dID, Exists: false})
			continue
		}

		dev, dErr := s.GetDevice(dID)
		if dErr != nil && !errors.Is(dErr, ErrNotFound) {
			return nil, dErr
		}
		if dErr != nil || dev.Revoked || dev.RoomID != rID {
			out = append(out, RoomMembershipStatus{RoomID: rID, DeviceID: dID, Exists: false})
			continue
		}

		var used int64
		var cnt int
		_ = s.db.QueryRow(`
			SELECT COALESCE(SUM(size_bytes), 0), COUNT(*)
			FROM items
			WHERE room_id = ? AND (pinned = 1 OR expires_at IS NULL OR expires_at > ?)`,
			rID, nowMs,
		).Scan(&used, &cnt)

		out = append(out, RoomMembershipStatus{
			RoomID:      rID,
			DeviceID:    dID,
			Exists:      true,
			DisplayName: room.DisplayName,
			IsOwner:     dev.IsOwner,
			ItemCount:   cnt,
			UsedBytes:   used,
			QuotaBytes:  room.QuotaBytes,
			CreatedAt:   room.CreatedAt,
			ExpiresAt:   room.ExpiresAt,
		})
	}
	return out, nil
}

// CountActiveOwners returns how many non-revoked owner devices exist in a room.
func (s *Store) CountActiveOwners(roomID string) (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE room_id = ? AND is_owner = 1 AND revoked = 0`, roomID).Scan(&cnt)
	return cnt, err
}

// CreateDevice registers a paired device in SQLite.
func (s *Store) CreateDevice(d *Device) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := time.Now().UnixMilli()
	if d.CreatedAt == 0 {
		d.CreatedAt = now
	}
	if d.LastSeenAt == 0 {
		d.LastSeenAt = now
	}
	ownerInt := 0
	if d.IsOwner {
		ownerInt = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO devices (device_id, room_id, device_name, platform, secret_hash, is_owner, revoked, last_seen_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		d.DeviceID, d.RoomID, d.DeviceName, d.Platform, d.SecretHash, ownerInt, d.LastSeenAt, d.CreatedAt,
	)
	return err
}

// GetDevice retrieves a device by device_id.
func (s *Store) GetDevice(deviceID string) (*Device, error) {
	var d Device
	var ownerInt, revokedInt int
	err := s.db.QueryRow(`
		SELECT device_id, room_id, device_name, platform, secret_hash, is_owner, revoked, last_seen_at, created_at
		FROM devices WHERE device_id = ?`, deviceID,
	).Scan(&d.DeviceID, &d.RoomID, &d.DeviceName, &d.Platform, &d.SecretHash, &ownerInt, &revokedInt, &d.LastSeenAt, &d.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.IsOwner = ownerInt == 1
	d.Revoked = revokedInt == 1
	return &d, nil
}

// TouchDevice updates last_seen_at for a device.
func (s *Store) TouchDevice(deviceID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.Exec(`UPDATE devices SET last_seen_at = ? WHERE device_id = ?`, time.Now().UnixMilli(), deviceID)
	return err
}

// ListRoomDevices returns all devices registered to roomID.
func (s *Store) ListRoomDevices(roomID string) ([]Device, error) {
	rows, err := s.db.Query(`
		SELECT device_id, room_id, device_name, platform, is_owner, revoked, last_seen_at, created_at
		FROM devices WHERE room_id = ? ORDER BY is_owner DESC, last_seen_at DESC`, roomID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Device, 0)
	for rows.Next() {
		var d Device
		var ownerInt, revokedInt int
		if err := rows.Scan(&d.DeviceID, &d.RoomID, &d.DeviceName, &d.Platform, &ownerInt, &revokedInt, &d.LastSeenAt, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.IsOwner = ownerInt == 1
		d.Revoked = revokedInt == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevice marks devices.revoked = 1 and wipes secret_hash for a device in roomID.
func (s *Store) RevokeDevice(roomID, targetDeviceID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.Exec(`UPDATE devices SET revoked = 1, secret_hash = 'revoked' WHERE room_id = ? AND device_id = ?`, roomID, targetDeviceID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func quotaError(err error) error {
	if err != nil && strings.Contains(err.Error(), "room quota exceeded") {
		return ErrQuotaExceeded
	}
	return err
}

// CreateTextItem inserts a shared text/clipboard item into a room.
func (s *Store) CreateTextItem(roomID, deviceID, textContent, encMeta string) (*Item, error) {
	room, err := s.GetRoom(roomID)
	if err != nil {
		return nil, err
	}
	sizeBytes := int64(len(textContent))
	quota, err := s.GetRoomQuota(roomID)
	if err != nil {
		return nil, err
	}
	if quota.UsedBytes+sizeBytes > room.QuotaBytes {
		return nil, ErrQuotaExceeded
	}

	now := time.Now().UnixMilli()
	var expPtr *int64
	if room.TTLHours > 0 {
		exp := now + int64(room.TTLHours)*3600*1000
		if room.ExpiresAt > 0 && exp > room.ExpiresAt {
			exp = room.ExpiresAt
		}
		expPtr = &exp
	}

	item := &Item{
		ItemID:      fmt.Sprintf("%013d-%s", now, shortRandSuffix()),
		RoomID:      roomID,
		DeviceID:    deviceID,
		ItemType:    "text",
		TextContent: textContent,
		MimeType:    "text/plain; charset=utf-8",
		SizeBytes:   sizeBytes,
		EncMeta:     encMeta,
		CreatedAt:   now,
		ExpiresAt:   expPtr,
	}

	s.writeMu.Lock()
	_, err = s.db.Exec(`
		INSERT INTO items (item_id, room_id, device_id, item_type, text_content, mime_type, size_bytes, enc_meta, pinned, created_at, expires_at)
		VALUES (?, ?, ?, 'text', ?, ?, ?, ?, 0, ?, ?)`,
		item.ItemID, item.RoomID, item.DeviceID, item.TextContent, item.MimeType, item.SizeBytes, nullStr(item.EncMeta), item.CreatedAt, expPtr,
	)
	s.writeMu.Unlock()
	if err != nil {
		return nil, quotaError(err)
	}
	if dev, err := s.GetDevice(deviceID); err == nil {
		item.DeviceName = dev.DeviceName
	}
	return item, nil
}

// GetItem retrieves an item by item_id.
func (s *Store) GetItem(itemID string) (*Item, error) {
	var it Item
	var fn, txt, mime, b3, rel, enc, devName sql.NullString
	var exp sql.NullInt64
	var pinnedInt int

	err := s.db.QueryRow(`
		SELECT i.item_id, i.room_id, i.device_id, d.device_name, i.item_type,
		       i.filename, i.text_content, i.mime_type, i.size_bytes, i.blake3_hash,
		       i.storage_relpath, i.enc_meta, i.pinned, i.created_at, i.expires_at
		FROM items i
		LEFT JOIN devices d ON d.device_id = i.device_id
		WHERE i.item_id = ?`, itemID,
	).Scan(&it.ItemID, &it.RoomID, &it.DeviceID, &devName, &it.ItemType,
		&fn, &txt, &mime, &it.SizeBytes, &b3, &rel, &enc, &pinnedInt, &it.CreatedAt, &exp)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	it.DeviceName = devName.String
	it.Filename = fn.String
	it.TextContent = txt.String
	it.MimeType = mime.String
	it.Blake3Hash = b3.String
	it.StorageRelPath = rel.String
	it.EncMeta = enc.String
	it.Pinned = pinnedInt == 1
	if exp.Valid {
		v := exp.Int64
		it.ExpiresAt = &v
	}
	return &it, nil
}

// ListItems returns items in roomID.
func (s *Store) ListItems(roomID string, sinceMs int64, limit int) ([]Item, error) {
	if _, err := s.GetRoom(roomID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	now := time.Now().UnixMilli()
	var rows *sql.Rows
	var err error
	if sinceMs > 0 {
		rows, err = s.db.Query(`
			SELECT i.item_id, i.room_id, i.device_id, d.device_name, i.item_type,
			       i.filename, i.text_content, i.mime_type, i.size_bytes, i.blake3_hash,
			       i.storage_relpath, i.enc_meta, i.pinned, i.created_at, i.expires_at
			FROM items i
			LEFT JOIN devices d ON d.device_id = i.device_id
			WHERE i.room_id = ? AND i.created_at > ? AND (i.pinned = 1 OR i.expires_at IS NULL OR i.expires_at > ?)
			ORDER BY i.created_at ASC
			LIMIT ?`, roomID, sinceMs, now, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT i.item_id, i.room_id, i.device_id, d.device_name, i.item_type,
			       i.filename, i.text_content, i.mime_type, i.size_bytes, i.blake3_hash,
			       i.storage_relpath, i.enc_meta, i.pinned, i.created_at, i.expires_at
			FROM items i
			LEFT JOIN devices d ON d.device_id = i.device_id
			WHERE i.room_id = ? AND (i.pinned = 1 OR i.expires_at IS NULL OR i.expires_at > ?)
			ORDER BY i.created_at DESC
			LIMIT ?`, roomID, now, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]Item, 0)
	for rows.Next() {
		var it Item
		var fn, txt, mime, b3, rel, enc, devName sql.NullString
		var exp sql.NullInt64
		var pinnedInt int
		if err := rows.Scan(&it.ItemID, &it.RoomID, &it.DeviceID, &devName, &it.ItemType,
			&fn, &txt, &mime, &it.SizeBytes, &b3, &rel, &enc, &pinnedInt, &it.CreatedAt, &exp); err != nil {
			return nil, err
		}
		it.DeviceName = devName.String
		it.Filename = fn.String
		it.TextContent = txt.String
		it.MimeType = mime.String
		it.Blake3Hash = b3.String
		it.StorageRelPath = rel.String
		it.EncMeta = enc.String
		it.Pinned = pinnedInt == 1
		if exp.Valid {
			v := exp.Int64
			it.ExpiresAt = &v
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// SetItemPinned toggles pinned status so important items are exempt from item TTL/LRU eviction (until the room itself expires/destroys).
func (s *Store) SetItemPinned(itemID string, pinned bool) (*Item, error) {
	s.writeMu.Lock()
	p := 0
	if pinned {
		p = 1
	}
	res, err := s.db.Exec(`UPDATE items SET pinned = ? WHERE item_id = ?`, p, itemID)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetItem(itemID)
}

// DeleteItem deletes an item's DB record and removes its physical blob file if present.
func (s *Store) DeleteItem(itemID string) (*Item, error) {
	it, err := s.GetItem(itemID)
	if err != nil {
		return nil, err
	}
	s.writeMu.Lock()
	_, err = s.db.Exec(`DELETE FROM items WHERE item_id = ?`, itemID)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	if it.StorageRelPath != "" {
		if full, err := s.ResolveItemPath(it.StorageRelPath); err == nil {
			_ = os.Remove(full)
		}
	}
	return it, nil
}

// GetRoomQuota returns current storage usage and configured quota for roomID.
func (s *Store) GetRoomQuota(roomID string) (*RoomQuota, error) {
	room, err := s.GetRoom(roomID)
	if err != nil {
		return nil, err
	}
	var used int64
	var cnt int
	var reserved int64
	err = s.db.QueryRow(`SELECT COALESCE(SUM(size_bytes),0),COUNT(*),
        (SELECT COALESCE(SUM(total_size),0) FROM upload_sessions WHERE room_id=?)
        FROM items WHERE room_id=?`, roomID, roomID).Scan(&used, &cnt, &reserved)
	if err != nil {
		return nil, err
	}
	return &RoomQuota{
		RoomID:        roomID,
		UsedBytes:     used,
		ReservedBytes: reserved,
		QuotaBytes:    room.QuotaBytes,
		ItemCount:     cnt,
	}, nil
}

func nullStr(v string) any {
	if v == "" {
		return nil
	}
	return v
}
