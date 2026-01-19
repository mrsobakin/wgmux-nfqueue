package main

import (
	"context"
	"log"
	"net"
	"strconv"

	"github.com/AkihiroSuda/go-netfilter-queue"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type PacketAction int

const (
	ActionAccept PacketAction = iota
	ActionDrop
	ActionRewritten
)

type Handler func(*layers.IPv4, *layers.UDP) PacketAction

func openQueue(ctx context.Context, queueNum uint16, handler Handler) error {
	q, err := netfilter.NewNFQueue(queueNum, 100, netfilter.NF_DEFAULT_PACKET_SIZE)
	if err != nil {
		panic(err)
		return err
	}
	defer q.Close()

	log.Printf("NFQUEUE %d opened", queueNum)

	for {
		select {
		case <-ctx.Done():
			return nil
		case p :=<-q.GetPackets():
			ipv4 := p.Packet.NetworkLayer().(*layers.IPv4)
			udp := p.Packet.TransportLayer().(*layers.UDP)

			switch handler(ipv4, udp) {
			case ActionAccept:
				// log.Printf("Sending as-is: %v", p.Packet.Data())
				p.SetVerdict(netfilter.NF_ACCEPT)

			case ActionDrop:
				// log.Printf("Dropping packet: %v", p.Packet.Data())
				p.SetVerdict(netfilter.NF_DROP)

			case ActionRewritten:
				buf := gopacket.NewSerializeBuffer()

				udp.SetNetworkLayerForChecksum(ipv4)
				err := gopacket.SerializePacket(buf, gopacket.SerializeOptions{
					ComputeChecksums: true,
				}, p.Packet)
				if err != nil {
					panic(err)
				}

				// log.Printf("Packet was rewritten: %v", buf.Bytes())

				p.SetVerdictWithPacket(netfilter.NF_ACCEPT, buf.Bytes())
			}
		}
	}
}

func main() {
	cfg, err := LoadConfig("./config.toml")
	if err != nil {
		panic(err)
	}

	peers := NewWgPeers(cfg.Device)
	sessions := NewSessionMap()

	ctx := context.Background()

	go peers.RunUpdate(ctx)
	go sessions.RunSweep(ctx)

	go openQueue(ctx, 0, func(ipv4 *layers.IPv4, udp *layers.UDP) PacketAction {
		src := net.UDPAddr{
			IP: ipv4.SrcIP,
			Port: int(udp.SrcPort),
		}

		info := ParsePacket(udp.Payload)
		if info.Type == -1 {
			// log.Printf("Received invalid packet on master from %s", src.String())
			return ActionDrop
		}

		if info.Type == TypeHandshakeInitiation {
			// log.Printf("Packet from %s [sid=%d] is handshake init. Sending to hub", src.String(), info.SenderIdx)
			return ActionAccept
		}

		dst, port := sessions.OnResponderPacket(src, info.ReceiverIdx)

		if dst == nil {
			// log.Printf("Packet from %s [sid=%d] is for unknown dest. Sending to hub", src.String(), info.SenderIdx)
			return ActionAccept
		}

		udp.SrcPort = layers.UDPPort(port)
		udp.DstPort = layers.UDPPort(dst.Port)
		ipv4.DstIP = dst.IP
		// log.Printf("Forwarding packet from %s to %s [rid=%d]", src.String(), dst.String(), info.ReceiverIdx)

		return ActionRewritten
	})
	// if err != nil {
	// 	panic(err)
	// }

	for portStr, key := range cfg.Peers {
		port, _ := strconv.Atoi(portStr)
		go openQueue(ctx, 1, func(ipv4 *layers.IPv4, udp *layers.UDP) PacketAction {
			src := net.UDPAddr{
				IP: ipv4.SrcIP,
				Port: int(udp.SrcPort),
			}

			if !peers.IsConnected(src.IP) {
				return ActionDrop
			}

			info := ParsePacket(udp.Payload)
			if info.Type == -1 {
				return ActionDrop
			}

			dst := peers.EndpointFor(key)
			// log.Printf("Port %d is associated with dst=%s", port, dst.String())

			if info.Type == TypeHandshakeInitiation {
				sessions.OnInititiatorPacket(src, *dst, info.SenderIdx, port)
			}

			// forward to dst from master
			udp.SrcPort = 10000
			udp.DstPort = layers.UDPPort(dst.Port)
			ipv4.DstIP = dst.IP
			// log.Printf("Forwarding packet from %s to %s", src.String(), dst.String())

			return ActionRewritten
		})
		break
	}

	go openQueue(ctx, 2, func(ipv4 *layers.IPv4, udp *layers.UDP) PacketAction {
		ipv4.SrcIP = net.IPv4(192, 168, 122, 1)
		return ActionRewritten
	})

	err = openQueue(ctx, 3, func(ipv4 *layers.IPv4, udp *layers.UDP) PacketAction {
		ipv4.SrcIP = net.IPv4(192, 168, 122, 1)
		return ActionRewritten
	})

	select {}
}
