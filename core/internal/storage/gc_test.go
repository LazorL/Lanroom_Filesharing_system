package storage_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"lanroom/core/internal/storage"
)

func TestTTLQuotaAndRoomRetentionGC(t *testing.T) {
	s, err := storage.NewStore(t.TempDir(), 4)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close()

	err = s.CreateRoom(&storage.Room{
		RoomID:       "gcroom",
		DisplayName:  "GC Room",
		PasswordHash: "dummy",
		E2EESalt:     "salt",
		QuotaBytes:   100,
		TTLHours:     1,
	})
	if err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	err = s.CreateDevice(&storage.Device{
		DeviceID:   "dev-1",
		RoomID:     "gcroom",
		DeviceName: "Tester",
		Platform:   "windows",
		SecretHash: "sealed",
		IsOwner:    true,
	})
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	it1, err := s.CreateTextItem("gcroom", "dev-1", "pinned-important-item", "")
	if err != nil {
		t.Fatalf("CreateTextItem 1: %v", err)
	}
	_, _ = s.SetItemPinned(it1.ItemID, true)

	it2, err := s.CreateTextItem("gcroom", "dev-1", "ephemeral-item-that-expires", "")
	if err != nil {
		t.Fatalf("CreateTextItem 2: %v", err)
	}

	// Advance 2 hours -> unpinned 1-hour item expires, while pinned item & 7-day room survive.
	res, err := s.RunGC(time.Now().Add(2 * time.Hour))
	if err != nil {
		t.Fatalf("RunGC(2h): %v", err)
	}
	if len(res.DeletedItems) != 1 || res.DeletedItems[0].ItemID != it2.ItemID {
		t.Fatalf("expected only unpinned expired item %s to be deleted, got %+v", it2.ItemID, res.DeletedItems)
	}
	if _, err := s.GetItem(it1.ItemID); err != nil {
		t.Fatalf("pinned item must survive 2h GC: %v", err)
	}

	// Advance past 7 days -> entire room (including pinned items & devices) is automatically destroyed!
	res7d, err := s.RunGC(time.Now().Add(8 * 24 * time.Hour))
	if err != nil {
		t.Fatalf("RunGC(8d): %v", err)
	}
	if len(res7d.DestroyedRooms) != 1 || res7d.DestroyedRooms[0] != "gcroom" {
		t.Fatalf("expected gcroom to be destroyed after 7 days, got %+v", res7d.DestroyedRooms)
	}
	if _, err := s.GetRoom("gcroom"); err == nil {
		t.Fatalf("destroyed room should not exist")
	}
	if _, err := s.GetItem(it1.ItemID); err == nil {
		t.Fatalf("items of destroyed room must be deleted")
	}
}

func TestPendingUploadsReserveRoomQuota(t *testing.T) {
	s, err := storage.NewStore(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.CreateRoom(&storage.Room{RoomID: "quota", PasswordHash: "test", E2EESalt: "test", QuotaBytes: 100}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateDevice(&storage.Device{RoomID: "quota", DeviceID: "dev", SecretHash: "test"}); err != nil {
		t.Fatal(err)
	}
	p := storage.InitUploadParams{RoomID: "quota", DeviceID: "dev", Filename: "encrypted.bin", TotalSize: 60}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := s.InitUpload(p); results <- err }()
	}
	wg.Wait()
	close(results)
	var admitted, rejected int
	for err := range results {
		switch {
		case err == nil:
			admitted++
		case errors.Is(err, storage.ErrQuotaExceeded):
			rejected++
		default:
			t.Fatal(err)
		}
	}
	if admitted != 1 || rejected != 1 {
		t.Fatalf("admitted=%d rejected=%d", admitted, rejected)
	}
	if _, err = s.CreateTextItem("quota", "dev", string(make([]byte, 41)), ""); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("text exceeded reservation: %v", err)
	}
	quota, err := s.GetRoomQuota("quota")
	if err != nil || quota.ReservedBytes != 60 {
		t.Fatalf("reservation: %+v %v", quota, err)
	}
	if _, err = s.RunGC(time.Now().Add(25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InitUpload(p); err != nil {
		t.Fatalf("reservation not released: %v", err)
	}
}
