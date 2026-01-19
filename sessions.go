package main

import (
	"context"
	"net"
	"sync"
	"time"
)

func addrsEqual(a, b net.UDPAddr) bool {
	return a.IP.Equal(b.IP) && a.Port == b.Port
}

type ReflectedSession struct {
	Established  bool
	InitiatorIP  net.UDPAddr
	ResponderIP  net.UDPAddr
	InitiatorIdx uint32
	Port int
	FirstSeen    time.Time
}

type SessionMap struct {
	sessions map[uint32]*ReflectedSession
	mu       sync.Mutex
}

func NewSessionMap() *SessionMap {
	return &SessionMap{
		sessions: make(map[uint32]*ReflectedSession),
	}
}

// Initiator -> Responder via Hub
func (m *SessionMap) OnInititiatorPacket(src net.UDPAddr, dst net.UDPAddr, senderIdx uint32, port int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if session, ok := m.sessions[senderIdx]; ok {
		// senders that did not recive an answer are forbidden to send more packets
		return session.Established && addrsEqual(session.InitiatorIP, src)
	}

	m.sessions[senderIdx] = &ReflectedSession{
		Established:  false,
		InitiatorIP:  src,
		ResponderIP:  dst,
		InitiatorIdx: senderIdx,
		Port: port,
		FirstSeen:    time.Now(),
	}

	return true
}

// Responder -> (Initiator via Hub) OR Hub
func (m *SessionMap) OnResponderPacket(src net.UDPAddr, receiverIdx uint32) (*net.UDPAddr, int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, ok := m.sessions[receiverIdx]
	if !ok {
		return nil, 0
	}

	if !addrsEqual(src, session.ResponderIP) {
		return nil, 0
	}

	session.Established = true

	return &session.InitiatorIP, session.Port
}

func (m *SessionMap) Sweep() {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	for k, v := range m.sessions {
		if now.Sub(v.FirstSeen) >= 5*time.Minute {
			delete(m.sessions, k)
		}
	}
}

func (m *SessionMap) RunSweep(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()

	for {
		select {
		case <-t.C:
			m.Sweep()
		case <-ctx.Done():
			return
		}
	}
}
