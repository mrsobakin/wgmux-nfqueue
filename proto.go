package main

import (
	"encoding/binary"
)

const (
	TypeHandshakeInitiation = 1
	TypeHandshakeResponse   = 2
	TypeCookieReply         = 3
	TypeData                = 4
)

type PacketInfo struct {
	Type        int
	SenderIdx   uint32
	ReceiverIdx uint32
}

func ParsePacket(packet []byte) PacketInfo {
	info := PacketInfo{
		Type: -1,
	}

	if len(packet) < 12 {
		return info
	}

	switch packet[0] {
	case 1:
		info.Type = TypeHandshakeInitiation
		info.SenderIdx = binary.LittleEndian.Uint32(packet[4:8])
	case 2:
		info.Type = TypeHandshakeResponse
		info.SenderIdx = binary.LittleEndian.Uint32(packet[4:8])
		info.ReceiverIdx = binary.LittleEndian.Uint32(packet[8:12])
	case 3:
		info.Type = TypeCookieReply
		info.ReceiverIdx = binary.LittleEndian.Uint32(packet[4:8])
	case 4:
		info.Type = TypeData
		info.ReceiverIdx = binary.LittleEndian.Uint32(packet[4:8])
	}

	return info
}
