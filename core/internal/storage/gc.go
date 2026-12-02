package storage

import (
	"os"
	"time"
)

// GCResult summarizes destroyed rooms, deleted items, and cleaned orphan upload sessions during a GC sweep.
type GCResult struct {
	DestroyedRooms []string
	DeletedItems   []Item
	OrphanUploads  int
	ReclaimedBytes int64
}

// RunGC executes 7-day room expiration destruction, item TTL cleanup, room quota eviction, and 24-hour orphan upload cleanup.
func (s *Store) RunGC(now time.Time) (*GCResult, error) {
	res := &GCResult{}
	nowMs := now.UnixMilli()

	// 0. Destroy rooms that have reached their 7-day retention deadline.
	expiredRoomIDs, err := s.findExpiredRoomIDs(nowMs)
	if err != nil {
		return nil, err
	}
	for _, rID := range expiredRoomIDs {
		if dErr := s.DestroyRoom(rID); dErr == nil {
			res.DestroyedRooms = append(res.DestroyedRooms, rID)
		}
	}

	// 1. Delete expired unpinned items inside still-active rooms.
	expiredIDs, err := s.findExpiredItemIDs(nowMs)
	if err != nil {
		return nil, err
	}
	for _, id := range expiredIDs {
		if deleted, dErr := s.DeleteItem(id); dErr == nil {
			res.DeletedItems = append(res.DeletedItems, *deleted)
			res.ReclaimedBytes += deleted.SizeBytes
		}
	}

	// 2. Enforce room quota limits (evict oldest unpinned items first).
	roomRows, err := s.db.Query(`SELECT room_id, quota_bytes FROM rooms`)
	if err == nil {
		type roomCap struct {
			id    string
			quota int64
		}
		var rooms []roomCap
		for roomRows.Next() {
			var rc roomCap
			if err := roomRows.Scan(&rc.id, &rc.quota); err == nil {
				rooms = append(rooms, rc)
			}
		}
		roomRows.Close()

		for _, rc := range rooms {
			q, err := s.GetRoomQuota(rc.id)
			if err != nil || q.UsedBytes <= rc.quota {
				continue
			}
			excess := q.UsedBytes - rc.quota
			candidates, err := s.findOldestUnpinnedItemIDs(rc.id)
			if err != nil {
				continue
			}
			var freed int64
			for _, id := range candidates {
				if freed >= excess {
					break
				}
				if deleted, dErr := s.DeleteItem(id); dErr == nil {
					res.DeletedItems = append(res.DeletedItems, *deleted)
					res.ReclaimedBytes += deleted.SizeBytes
					freed += deleted.SizeBytes
				}
			}
		}
	}

	// 3. Clean orphan upload sessions untouched for > 24 hours.
	cutoffMs := now.Add(-24 * time.Hour).UnixMilli()
	uRows, err := s.db.Query(`SELECT upload_id, temp_path FROM upload_sessions WHERE updated_at <= ?`, cutoffMs)
	if err == nil {
		type orphan struct {
			uid  string
			path string
		}
		var orphans []orphan
		for uRows.Next() {
			var o orphan
			if err := uRows.Scan(&o.uid, &o.path); err == nil {
				orphans = append(orphans, o)
			}
		}
		uRows.Close()

		for _, o := range orphans {
			_ = os.Remove(o.path)
			s.writeMu.Lock()
			_, _ = s.db.Exec(`DELETE FROM upload_sessions WHERE upload_id = ?`, o.uid)
			s.writeMu.Unlock()
			s.uploadLocks.Delete(o.uid)
			res.OrphanUploads++
		}
	}

	return res, nil
}

func (s *Store) findExpiredRoomIDs(nowMs int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT room_id FROM rooms WHERE expires_at IS NOT NULL AND expires_at <= ?`, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (s *Store) findExpiredItemIDs(nowMs int64) ([]string, error) {
	rows, err := s.db.Query(`
		SELECT item_id FROM items
		WHERE pinned = 0 AND expires_at IS NOT NULL AND expires_at <= ?`, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (s *Store) findOldestUnpinnedItemIDs(roomID string) ([]string, error) {
	rows, err := s.db.Query(`
		SELECT item_id FROM items
		WHERE room_id = ? AND pinned = 0
		ORDER BY created_at ASC`, roomID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}
