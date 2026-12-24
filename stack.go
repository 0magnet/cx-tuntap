package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	stackNIC           = 1
	tcpDialsWaitingMax = 1024
	tcpKeepaliveIdle   = 60 * time.Second
)

// flowRelay carries the flows the stack takes to where the verdict says.
type flowRelay interface {
	// flowTCP dials the far end, then calls accept and copies until both
	// ends are done. An error before accept refuses the connection.
	flowTCP(ctx context.Context, f flow, accept func() (net.Conn, error)) error
	flowUDP(ctx context.Context, f flow, near net.Conn) error
}

// stackStart ends every TCP connection and UDP flow of the adapter in this
// process and hands each one to relay.
func stackStart(ctx context.Context, a *adapter, relay flowRelay) (*stack.Stack, error) {
	link, err := fdbased.New(&fdbased.Options{FDs: []int{a.adapterFile}, MTU: uint32(a.adapterMTU)})
	if err != nil {
		return nil, fmt.Errorf("read the adapter: %w", err)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	selectiveAck := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &selectiveAck); err != nil {
		return nil, fmt.Errorf("turn on SACK: %s", err)
	}
	if err := s.CreateNIC(stackNIC, link); err != nil {
		return nil, fmt.Errorf("make the interface of the stack: %s", err)
	}
	// Promiscuous takes packets to any address, spoofing answers from them.
	if err := s.SetPromiscuousMode(stackNIC, true); err != nil {
		return nil, fmt.Errorf("take every address: %s", err)
	}
	if err := s.SetSpoofing(stackNIC, true); err != nil {
		return nil, fmt.Errorf("answer from every address: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: stackNIC},
		{Destination: header.IPv6EmptySubnet, NIC: stackNIC},
	})

	tcpForwarder := tcp.NewForwarder(s, 0, tcpDialsWaitingMax, func(request *tcp.ForwarderRequest) {
		go flowTCPTake(ctx, request, relay)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(s, func(request *udp.ForwarderRequest) bool {
		f := flowOf("udp", request.ID())
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			return true
		}
		go func() {
			near := gonet.NewUDPConn(&queue, endpoint)
			defer near.Close()              //nolint:errcheck
			_ = relay.flowUDP(ctx, f, near) //nolint:errcheck // logged by the relay
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	return s, nil
}

func flowTCPTake(ctx context.Context, request *tcp.ForwarderRequest, relay flowRelay) {
	accepted := false
	err := relay.flowTCP(ctx, flowOf("tcp", request.ID()), func() (net.Conn, error) {
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			return nil, fmt.Errorf("take the connection: %s", err)
		}
		accepted = true
		request.Complete(false)
		endpoint.SocketOptions().SetKeepAlive(true)
		idle := tcpip.KeepaliveIdleOption(tcpKeepaliveIdle)
		_ = endpoint.SetSockOpt(&idle) //nolint:errcheck // only a slower cleanup
		return gonet.NewTCPConn(&queue, endpoint), nil
	})
	if !accepted {
		request.Complete(err != nil) // a reset: the program reads "refused"
	}
}

func flowOf(protocol string, id stack.TransportEndpointID) flow {
	return flow{
		flowProtocol:    protocol,
		flowSource:      addrPortUnmap(id.Remote),
		flowDestination: addrPortUnmap(id.Local),
	}
}

func addrPortUnmap(end netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(end.Addr().Unmap(), end.Port())
}
