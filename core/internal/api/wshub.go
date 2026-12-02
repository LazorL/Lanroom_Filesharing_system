package api

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// WSEvent is the JSON envelope pushed over WS /api/rooms/:id/ws.
type WSEvent struct {
	Type      string `json:"type"` // item_added | item_deleted | item_updated | device_status | room_quota | revoked | room_destroyed
	RoomID    string `json:"room_id"`
	Timestamp int64  `json:"timestamp"`
	Payload   any    `json:"payload"`
}

type wsClient struct {
	roomID   string
	deviceID string
	conn     *websocket.Conn
	send     chan []byte
	done     chan struct{}
	writeMu  sync.Mutex
	closeOne sync.Once
}

func (c *wsClient) close() {
	c.closeOne.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// WSHub manages active room WebSocket connections, real-time broadcasts, and instant device/room disconnects.
type WSHub struct {
	mu    sync.RWMutex
	rooms map[string]map[*wsClient]struct{}
}

func NewWSHub() *WSHub {
	return &WSHub{
		rooms: make(map[string]map[*wsClient]struct{}),
	}
}

// Register attaches a WebSocket connection to roomID for deviceID and pumps outbound/inbound frames until closed.
func (h *WSHub) Register(roomID, deviceID string, conn *websocket.Conn, stillAuthorized func() bool, onStateChange func(roomID, deviceID string, online bool)) {
	client := &wsClient{
		roomID:   roomID,
		deviceID: deviceID,
		conn:     conn,
		send:     make(chan []byte, 64),
		done:     make(chan struct{}),
	}

	h.mu.Lock()
	// Serialize registration with revocation after the HTTP upgrade.
	if !stillAuthorized() {
		h.mu.Unlock()
		client.close()
		return
	}
	if h.rooms[roomID] == nil {
		h.rooms[roomID] = make(map[*wsClient]struct{})
	}
	h.rooms[roomID][client] = struct{}{}
	h.mu.Unlock()

	if onStateChange != nil {
		onStateChange(roomID, deviceID, true)
	}

	go h.writePump(client)
	h.readPump(client, onStateChange)
}

func (h *WSHub) unregister(client *wsClient, onStateChange func(roomID, deviceID string, online bool)) {
	stillOnline := false
	h.mu.Lock()
	if roomMap, ok := h.rooms[client.roomID]; ok {
		delete(roomMap, client)
		for other := range roomMap {
			if other.deviceID == client.deviceID {
				stillOnline = true
				break
			}
		}
		if len(roomMap) == 0 {
			delete(h.rooms, client.roomID)
		}
	}
	h.mu.Unlock()
	client.close()

	if !stillOnline && onStateChange != nil {
		onStateChange(client.roomID, client.deviceID, false)
	}
}

// Broadcast serializes an event and sends it non-blockingly to all connected clients in roomID.
func (h *WSHub) Broadcast(roomID, eventType string, payload any) {
	evt := WSEvent{
		Type:      eventType,
		RoomID:    roomID,
		Timestamp: time.Now().UnixMilli(),
		Payload:   payload,
	}
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}

	h.mu.RLock()
	roomMap := h.rooms[roomID]
	clients := make([]*wsClient, 0, len(roomMap))
	for c := range roomMap {
		clients = append(clients, c)
	}
	h.mu.RUnlock()

	for _, c := range clients {
		select {
		case c.send <- data:
		default:
			go c.close()
		}
	}
}

// DisconnectDevice immediately notifies and terminates all WebSocket sessions belonging to targetDeviceID in roomID.
func (h *WSHub) DisconnectDevice(roomID, targetDeviceID, reason string) int {
	evt, _ := json.Marshal(WSEvent{
		Type:      "revoked",
		RoomID:    roomID,
		Timestamp: time.Now().UnixMilli(),
		Payload:   map[string]string{"device_id": targetDeviceID, "reason": reason},
	})

	h.mu.RLock()
	roomMap := h.rooms[roomID]
	var targets []*wsClient
	for c := range roomMap {
		if c.deviceID == targetDeviceID {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range targets {
		c.writeMu.Lock()
		_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = c.conn.WriteMessage(websocket.TextMessage, evt)
		_ = c.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(4003, reason),
			time.Now().Add(2*time.Second))
		c.close()
		c.writeMu.Unlock()
	}
	return len(targets)
}

// DisconnectRoom sends a room_destroyed event to every connected client in roomID and closes all room sockets.
func (h *WSHub) DisconnectRoom(roomID, reason string) int {
	evt, _ := json.Marshal(WSEvent{
		Type:      "room_destroyed",
		RoomID:    roomID,
		Timestamp: time.Now().UnixMilli(),
		Payload:   map[string]string{"room_id": roomID, "reason": reason},
	})

	h.mu.Lock()
	roomMap := h.rooms[roomID]
	delete(h.rooms, roomID)
	targets := make([]*wsClient, 0, len(roomMap))
	for c := range roomMap {
		targets = append(targets, c)
	}
	h.mu.Unlock()

	for _, c := range targets {
		c.writeMu.Lock()
		_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = c.conn.WriteMessage(websocket.TextMessage, evt)
		_ = c.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(4004, reason),
			time.Now().Add(2*time.Second))
		c.close()
		c.writeMu.Unlock()
	}
	return len(targets)
}

// OnlineDevices returns a set of device_ids currently connected via WebSocket in roomID.
func (h *WSHub) OnlineDevices(roomID string) map[string]bool {
	out := make(map[string]bool)
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.rooms[roomID] {
		out[c.deviceID] = true
	}
	return out
}

func (h *WSHub) writePump(c *wsClient) {
	ticker := time.NewTicker(25 * time.Second)
	defer func() {
		ticker.Stop()
		c.close()
	}()

	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			if c.write(websocket.TextMessage, msg) != nil {
				return
			}
		case <-ticker.C:
			if c.write(websocket.PingMessage, nil) != nil {
				return
			}
		}
	}
}

func (c *wsClient) write(kind int, msg []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return c.conn.WriteMessage(kind, msg)
}

func (h *WSHub) readPump(c *wsClient, onStateChange func(roomID, deviceID string, online bool)) {
	defer h.unregister(c, onStateChange)

	c.conn.SetReadLimit(16 * 1024)
	_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
}
