package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"lanroom/core/internal/crypto"
)

const chunkCopyBufSize = 128 * 1024 // 128 KB fixed buffer (no io.ReadAll)

type InitUploadParams struct {
	RoomID         string
	DeviceID       string
	Filename       string
	MimeType       string
	TotalSize      int64
	ChunkSize      int64
	ExpectedBlake3 string
	EncMeta        string
}

func (s *Store) getUploadMutex(uploadID string) *sync.Mutex {
	v, _ := s.uploadLocks.LoadOrStore(uploadID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// SanitizeFilename strips any directory components and dangerous control chars to prevent path traversal / header injection.
func SanitizeFilename(raw string) string {
	replaced := strings.ReplaceAll(raw, "\\", "/")
	base := filepath.Base(replaced)
	base = strings.TrimSpace(base)
	base = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, base)
	if base == "" || base == "." || base == ".." {
		return "unnamed.bin"
	}
	return base
}

// InitUpload checks room quota, resumes a matching unfinished session if available, or creates a new pre-allocated upload session.
func (s *Store) InitUpload(p InitUploadParams) (*UploadSession, error) {
	if p.TotalSize < 0 {
		return nil, ErrInvalidChunk
	}
	room, err := s.GetRoom(p.RoomID)
	if err != nil {
		return nil, err
	}
	quota, err := s.GetRoomQuota(p.RoomID)
	if err != nil {
		return nil, err
	}
	if p.TotalSize > room.QuotaBytes-quota.UsedBytes {
		return nil, ErrQuotaExceeded
	}

	safeName := SanitizeFilename(p.Filename)
	mimeType := strings.TrimSpace(p.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	chunkSize := p.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize > 32*1024*1024 {
		chunkSize = 32 * 1024 * 1024
	}

	// Attempt to resume an existing unfinished upload session with identical attributes.
	if p.ExpectedBlake3 != "" {
		if existing, err := s.findResumableUpload(p.RoomID, p.DeviceID, safeName, p.TotalSize, p.ExpectedBlake3); err == nil && existing != nil {
			if st, statErr := os.Stat(existing.TempPath); statErr == nil && !st.IsDir() {
				return existing, nil
			}
		}
	}

	totalChunks := 0
	if p.TotalSize > 0 {
		totalChunks = int((p.TotalSize + chunkSize - 1) / chunkSize)
	}

	uploadID := crypto.NewUUID()
	tempPath := filepath.Join(s.tmpDir, uploadID+".part")
	now := time.Now().UnixMilli()
	sess := &UploadSession{
		UploadID:       uploadID,
		RoomID:         p.RoomID,
		DeviceID:       p.DeviceID,
		Filename:       safeName,
		MimeType:       mimeType,
		TotalSize:      p.TotalSize,
		ChunkSize:      chunkSize,
		TotalChunks:    totalChunks,
		ReceivedChunks: []int{},
		ExpectedBlake3: strings.ToLower(strings.TrimSpace(p.ExpectedBlake3)),
		EncMeta:        p.EncMeta,
		TempPath:       tempPath,
		UpdatedAt:      now,
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
		INSERT INTO upload_sessions (
			upload_id, room_id, device_id, filename, mime_type,
			total_size, chunk_size, total_chunks, received_chunks,
			expected_blake3, enc_meta, temp_path, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)`,
		sess.UploadID, sess.RoomID, sess.DeviceID, sess.Filename, sess.MimeType,
		sess.TotalSize, sess.ChunkSize, sess.TotalChunks,
		nullStr(sess.ExpectedBlake3), nullStr(sess.EncMeta), sess.TempPath, sess.UpdatedAt,
	)
	if err != nil {
		return nil, quotaError(err)
	}
	f, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = f.Truncate(p.TotalSize)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		_ = os.Remove(tempPath)
		return nil, err
	}
	return sess, nil
}

func (s *Store) findResumableUpload(roomID, deviceID, filename string, totalSize int64, expectedBlake3 string) (*UploadSession, error) {
	var uid string
	err := s.db.QueryRow(`
		SELECT upload_id FROM upload_sessions
		WHERE room_id = ? AND device_id = ? AND filename = ? AND total_size = ? AND expected_blake3 = ?
		ORDER BY updated_at DESC LIMIT 1`,
		roomID, deviceID, filename, totalSize, strings.ToLower(expectedBlake3),
	).Scan(&uid)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetUploadSession(uid)
}

// GetUploadSession fetches an UploadSession by upload_id.
func (s *Store) GetUploadSession(uploadID string) (*UploadSession, error) {
	var sess UploadSession
	var recJSON string
	var b3, enc sql.NullString
	err := s.db.QueryRow(`
		SELECT upload_id, room_id, device_id, filename, mime_type,
		       total_size, chunk_size, total_chunks, received_chunks,
		       expected_blake3, enc_meta, temp_path, updated_at
		FROM upload_sessions WHERE upload_id = ?`, uploadID,
	).Scan(
		&sess.UploadID, &sess.RoomID, &sess.DeviceID, &sess.Filename, &sess.MimeType,
		&sess.TotalSize, &sess.ChunkSize, &sess.TotalChunks, &recJSON,
		&b3, &enc, &sess.TempPath, &sess.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.ExpectedBlake3 = b3.String
	sess.EncMeta = enc.String
	_ = json.Unmarshal([]byte(recJSON), &sess.ReceivedChunks)
	if sess.ReceivedChunks == nil {
		sess.ReceivedChunks = []int{}
	}
	return &sess, nil
}

// WriteChunk streams chunkIdx directly to offset = chunkIdx * chunk_size using WriteAt (pwrite) without buffering whole chunks in RAM.
func (s *Store) WriteChunk(ctx context.Context, uploadID, deviceID string, chunkIdx int, body io.Reader, digest string) (*UploadSession, error) {
	select {
	case s.chunkSem <- struct{}{}:
		defer func() { <-s.chunkSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if chunkIdx < 0 {
		return nil, ErrInvalidChunk
	}
	// Distinct offsets can stream concurrently. Retries of the same offset are serialized.
	lock := &s.chunkLocks[chunkIdx%len(s.chunkLocks)]
	lock.Lock()
	defer lock.Unlock()
	sess, err := s.GetUploadSession(uploadID)
	if err != nil {
		return nil, err
	}
	if sess.DeviceID != deviceID {
		return nil, ErrForbidden
	}
	if chunkIdx < 0 || chunkIdx >= sess.TotalChunks {
		return nil, ErrInvalidChunk
	}

	expectedLen := sess.ChunkSize
	if chunkIdx == sess.TotalChunks-1 {
		expectedLen = sess.TotalSize - int64(chunkIdx)*sess.ChunkSize
	}

	alreadyReceived := slices.Contains(sess.ReceivedChunks, chunkIdx)
	hash := sha256.New()
	body = io.TeeReader(body, hash)
	if alreadyReceived {
		n, err := io.Copy(io.Discard, io.LimitReader(body, expectedLen+1))
		if err != nil {
			return nil, err
		}
		if n != expectedLen || hex.EncodeToString(hash.Sum(nil)) != digest {
			return nil, ErrInvalidChunk
		}
		return sess, nil
	}
	f, err := os.OpenFile(sess.TempPath, os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open temp file: %w", err)
	}
	defer f.Close()

	baseOffset := int64(chunkIdx) * sess.ChunkSize
	buf := make([]byte, chunkCopyBufSize)
	limited := io.LimitReader(body, expectedLen+1)
	var written int64

	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			if written+int64(n) > expectedLen {
				return nil, ErrInvalidChunk
			}
			if _, wErr := f.WriteAt(buf[:n], baseOffset+written); wErr != nil {
				return nil, fmt.Errorf("pwrite chunk %d: %w", chunkIdx, wErr)
			}
			written += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if written != expectedLen || hex.EncodeToString(hash.Sum(nil)) != digest {
		return nil, ErrInvalidChunk
	}

	// Update received_chunks idempotently under per-upload lock.
	uMu := s.getUploadMutex(uploadID)
	uMu.Lock()
	defer uMu.Unlock()

	latest, err := s.GetUploadSession(uploadID)
	if err != nil {
		return nil, err
	}
	found := false
	for _, idx := range latest.ReceivedChunks {
		if idx == chunkIdx {
			found = true
			break
		}
	}
	if !found {
		latest.ReceivedChunks = append(latest.ReceivedChunks, chunkIdx)
		sort.Ints(latest.ReceivedChunks)
	}
	recBytes, _ := json.Marshal(latest.ReceivedChunks)
	now := time.Now().UnixMilli()

	s.writeMu.Lock()
	_, err = s.db.Exec(`UPDATE upload_sessions SET received_chunks = ?, updated_at = ? WHERE upload_id = ?`,
		string(recBytes), now, uploadID)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	latest.UpdatedAt = now
	return latest, nil
}

// CompleteUpload verifies all chunks are present, computes streaming BLAKE3 digest, checks expected_blake3,
// atomically moves the blob into <filesDir>/<room_id>/<item_id>.bin, and creates the timeline Item.
func (s *Store) CompleteUpload(uploadID, deviceID, expectedBlake3Override string) (*Item, error) {
	// Reject unknown IDs before allocating a session mutex.
	if _, err := s.GetUploadSession(uploadID); err != nil {
		return nil, err
	}
	uMu := s.getUploadMutex(uploadID)
	uMu.Lock()
	defer uMu.Unlock()

	sess, err := s.GetUploadSession(uploadID)
	if err != nil {
		return nil, err
	}
	if sess.DeviceID != deviceID {
		return nil, ErrForbidden
	}
	if !crypto.ValidFileEnvelope(sess.EncMeta, sess.ChunkSize, sess.TotalSize) {
		return nil, ErrInvalidChunk
	}
	if len(sess.ReceivedChunks) != sess.TotalChunks {
		return nil, ErrIncompleteChunks
	}
	for i := 0; i < sess.TotalChunks; i++ {
		if sess.ReceivedChunks[i] != i {
			return nil, ErrIncompleteChunks
		}
	}

	room, err := s.GetRoom(sess.RoomID)
	if err != nil {
		return nil, err
	}
	quota, err := s.GetRoomQuota(sess.RoomID)
	if err != nil {
		return nil, err
	}
	if quota.UsedBytes+sess.TotalSize > room.QuotaBytes {
		return nil, ErrQuotaExceeded
	}

	actualHash, actualSize, err := crypto.FileBLAKE3(sess.TempPath)
	if err != nil {
		return nil, fmt.Errorf("compute blake3: %w", err)
	}
	if actualSize != sess.TotalSize {
		_ = s.abortUploadSession(sess)
		return nil, ErrInvalidChunk
	}

	wantHash := sess.ExpectedBlake3
	if expectedBlake3Override != "" {
		if wantHash != "" && !strings.EqualFold(wantHash, expectedBlake3Override) {
			return nil, ErrIntegrityMismatch
		}
		wantHash = strings.ToLower(strings.TrimSpace(expectedBlake3Override))
	}
	if wantHash != "" && !strings.EqualFold(actualHash, wantHash) {
		_ = s.abortUploadSession(sess)
		return nil, ErrIntegrityMismatch
	}

	now := time.Now().UnixMilli()
	itemID := fmt.Sprintf("%013d-%s", now, shortRandSuffix())
	relDir := sess.RoomID
	if err := os.MkdirAll(filepath.Join(s.filesDir, relDir), 0o755); err != nil {
		return nil, err
	}
	relPath := filepath.ToSlash(filepath.Join(relDir, itemID+".bin"))
	finalPath, err := s.ResolveItemPath(relPath)
	if err != nil {
		return nil, err
	}

	itemType := "file"
	if strings.HasPrefix(strings.ToLower(sess.MimeType), "image/") {
		itemType = "image"
	}
	var expPtr *int64
	if room.TTLHours > 0 {
		exp := now + int64(room.TTLHours)*3600*1000
		expPtr = &exp
	}

	item := &Item{
		ItemID:         itemID,
		RoomID:         sess.RoomID,
		DeviceID:       sess.DeviceID,
		ItemType:       itemType,
		Filename:       sess.Filename,
		MimeType:       sess.MimeType,
		SizeBytes:      sess.TotalSize,
		Blake3Hash:     actualHash,
		StorageRelPath: relPath,
		EncMeta:        sess.EncMeta,
		CreatedAt:      now,
		ExpiresAt:      expPtr,
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	removed, err := tx.Exec("DELETE FROM upload_sessions WHERE upload_id = ?", sess.UploadID)
	if err != nil {
		return nil, err
	}
	if n, err := removed.RowsAffected(); err != nil || n != 1 {
		return nil, ErrNotFound
	}
	_, err = tx.Exec(`
		INSERT INTO items (
			item_id, room_id, device_id, item_type, filename, mime_type,
			size_bytes, blake3_hash, storage_relpath, enc_meta, pinned, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		item.ItemID, item.RoomID, item.DeviceID, item.ItemType, item.Filename, item.MimeType,
		item.SizeBytes, item.Blake3Hash, item.StorageRelPath, nullStr(item.EncMeta), item.CreatedAt, expPtr,
	)
	if err != nil {
		return nil, quotaError(err)
	}
	if err = os.Rename(sess.TempPath, finalPath); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		if restoreErr := os.Rename(finalPath, sess.TempPath); restoreErr != nil {
			return nil, fmt.Errorf("commit: %v; restore upload: %w", err, restoreErr)
		}
		return nil, err
	}
	s.uploadLocks.Delete(uploadID)

	if dev, dErr := s.GetDevice(sess.DeviceID); dErr == nil {
		item.DeviceName = dev.DeviceName
	}
	return item, nil
}

func (s *Store) abortUploadSession(sess *UploadSession) error {
	_ = os.Remove(sess.TempPath)
	s.writeMu.Lock()
	_, err := s.db.Exec(`DELETE FROM upload_sessions WHERE upload_id = ?`, sess.UploadID)
	s.writeMu.Unlock()
	return err
}

func shortRandSuffix() string {
	h, err := crypto.RandomHex(6)
	if err != nil {
		return "000000"
	}
	return h
}
