package main

import (
	"context"
	"net"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Key wgtypes.Key

type WgPeers struct {
	cli    *wgctrl.Client
	device string

	connectedIps map[[4]byte]struct{}
	endpoints    map[Key]net.UDPAddr
	mu           sync.Mutex
}

func NewWgPeers(device string) *WgPeers {
	cli, _ := wgctrl.New()

	return &WgPeers{
		cli:          cli,
		device:       device,
		connectedIps: map[[4]byte]struct{}{},
		endpoints: make(map[Key]net.UDPAddr),
	}
}

func (p *WgPeers) IsConnected(ip net.IP) bool {
	ipv4 := ip.To4()

	if ipv4 == nil {
		return false
	}

	p.mu.Lock()
	_, ok := p.connectedIps[[4]byte(ipv4)]
	p.mu.Unlock()

	return ok
}

func (p *WgPeers) EndpointFor(key Key) *net.UDPAddr {
	p.mu.Lock()
	endpoint, ok := p.endpoints[key]
	p.mu.Unlock()

	if !ok {
		return nil
	}

	return &endpoint
}

func (p *WgPeers) Update() {
	dev, err := p.cli.Device(p.device)
	if err != nil {
		panic(err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for a := range p.connectedIps {
		delete(p.connectedIps, a)
	}

	for a := range p.endpoints {
		delete(p.endpoints, a)
	}

	for _, peer := range dev.Peers {
		if peer.Endpoint == nil {
			continue
		}

		ipv4 := peer.Endpoint.IP.To4()
		if ipv4 == nil {
			continue
		}

		p.connectedIps[[4]byte(ipv4)] = struct{}{}
		p.endpoints[Key(peer.PublicKey)] = *peer.Endpoint
	}
}

func (p *WgPeers) RunUpdate(ctx context.Context) error {
	t := time.NewTicker(5 * time.Second) // TODO
	defer t.Stop()

	for {
		select {
		case <-t.C:
			p.Update()
		case <-ctx.Done():
			return nil
		}
	}
}
