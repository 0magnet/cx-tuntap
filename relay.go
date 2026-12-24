package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	dialTimeout    = 15 * time.Second
	udpIdleTimeout = 60 * time.Second
	dnsPort        = 53
	datagramMax    = 64 << 10
	copyBufferSize = 64 << 10
)

var errBlocked = errors.New("blocked")

// verdictRelay asks the decider about each flow and carries it.
type verdictRelay struct {
	decider *decider
	log     *log.Logger
}

func (r *verdictRelay) decideLogged(ctx context.Context, f flow) verdict {
	v, who := r.decider.decide(ctx, f)
	target := ""
	if v.verdictTarget.IsValid() {
		target = " " + v.verdictTarget.String()
	}
	r.log.Printf("%s: %s%s by %s", f, v.verdictPlace, target, who)
	return v
}

func (r *verdictRelay) flowTCP(ctx context.Context, f flow, accept func() (net.Conn, error)) error {
	far, err := r.farDial(ctx, r.decideLogged(ctx, f), "tcp", f.flowDestination)
	if err != nil {
		if !errors.Is(err, errBlocked) {
			r.log.Printf("%s: %v", f, err)
		}
		return err
	}
	defer far.Close() //nolint:errcheck
	near, err := accept()
	if err != nil {
		return err
	}
	defer near.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = near.Close(); _ = far.Close() })
	defer stop()
	streamsJoin(near, far)
	return nil
}

func (r *verdictRelay) flowUDP(ctx context.Context, f flow, near net.Conn) error {
	v := r.decideLogged(ctx, f)
	if v.verdictPlace == verdictSocks5 {
		if f.flowDestination.Port() != dnsPort {
			r.log.Printf("%s: dropped, a SOCKS5 proxy gets TCP and DNS only", f)
			return errBlocked
		}
		return r.dnsOverStream(ctx, v, f, near)
	}
	far, err := r.farDial(ctx, v, "udp", f.flowDestination)
	if err != nil {
		return err
	}
	defer far.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = near.Close(); _ = far.Close() })
	defer stop()
	datagramsJoin(near, far)
	return nil
}

// farDial connects to where v sends a flow to destination.
func (r *verdictRelay) farDial(ctx context.Context, v verdict, network string, destination netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	switch v.verdictPlace {
	case verdictAccept:
		return dialMarked(ctx, network, destination)
	case verdictForward, verdictProcess:
		return dialMarked(ctx, network, v.verdictTarget)
	case verdictSocks5:
		proxy, err := dialMarked(ctx, "tcp", v.verdictTarget)
		if err != nil {
			return nil, fmt.Errorf("SOCKS5 proxy: %w", err)
		}
		if err := socks5Connect(proxy, destination); err != nil {
			_ = proxy.Close()
			return nil, fmt.Errorf("SOCKS5 proxy %s: %w", v.verdictTarget, err)
		}
		return proxy, nil
	}
	return nil, errBlocked
}

// dialMarked dials past the capture, on the normal routes of the machine.
func dialMarked(ctx context.Context, network string, target netip.AddrPort) (net.Conn, error) {
	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var markError error
		if err := raw.Control(func(file uintptr) {
			markError = unix.SetsockoptInt(int(file), unix.SOL_SOCKET, unix.SO_MARK, captureMark)
		}); err != nil {
			return err
		}
		return markError
	}}
	return dialer.DialContext(ctx, network, target.String())
}

// socks5Connect asks for destination, without authentication (RFC 1928).
func socks5Connect(proxy net.Conn, destination netip.AddrPort) error {
	if err := proxy.SetDeadline(time.Now().Add(dialTimeout)); err != nil {
		return err
	}
	request := []byte{5, 1, 0, 5, 1, 0}
	if destination.Addr().Is4() {
		request = append(request, 1)
	} else {
		request = append(request, 4)
	}
	request = append(request, destination.Addr().AsSlice()...)
	request = binary.BigEndian.AppendUint16(request, destination.Port())
	greeting := make([]byte, 2)
	if _, err := proxy.Write(request[:3]); err != nil {
		return err
	}
	if _, err := io.ReadFull(proxy, greeting); err != nil {
		return err
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return fmt.Errorf("it wants authentication or is not SOCKS5: % x", greeting)
	}
	if _, err := proxy.Write(request[3:]); err != nil {
		return err
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(proxy, head); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("it refused the connection with code %d", head[1])
	}
	rest := 0
	switch head[3] {
	case 1:
		rest = 4 + 2 - 1
	case 3:
		rest = int(head[4]) + 2
	case 4:
		rest = 16 + 2 - 1
	default:
		return fmt.Errorf("unknown address type %d", head[3])
	}
	if _, err := io.ReadFull(proxy, make([]byte, rest)); err != nil {
		return err
	}
	return proxy.SetDeadline(time.Time{})
}

// dnsOverStream sends each DNS question of a UDP flow over a TCP connection
// through the proxy (RFC 7766), as SOCKS5 CONNECT carries no datagrams.
func (r *verdictRelay) dnsOverStream(ctx context.Context, v verdict, f flow, near net.Conn) error {
	question := make([]byte, datagramMax)
	var answers sync.WaitGroup
	defer answers.Wait()
	for {
		if err := near.SetReadDeadline(time.Now().Add(udpIdleTimeout)); err != nil {
			return err
		}
		length, err := near.Read(question)
		if err != nil {
			return nil // idle, or the adapter went down
		}
		message := binary.BigEndian.AppendUint16(nil, uint16(length))
		message = append(message, question[:length]...)
		answers.Go(func() {
			answer, err := r.dnsExchange(ctx, v, f.flowDestination, message)
			if err != nil {
				r.log.Printf("%s: DNS: %v", f, err)
				return
			}
			_, _ = near.Write(answer) //nolint:errcheck // the asker is gone
		})
	}
}

func (r *verdictRelay) dnsExchange(ctx context.Context, v verdict, server netip.AddrPort, message []byte) ([]byte, error) {
	far, err := r.farDial(ctx, v, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer far.Close() //nolint:errcheck
	if err := far.SetDeadline(time.Now().Add(dialTimeout)); err != nil {
		return nil, err
	}
	if _, err := far.Write(message); err != nil {
		return nil, err
	}
	var length uint16
	if err := binary.Read(far, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	answer := make([]byte, length)
	_, err = io.ReadFull(far, answer)
	return answer, err
}

// streamsJoin copies both ways. The end of one direction goes on as a half
// close, and the other direction finishes by itself.
func streamsJoin(a, b net.Conn) {
	var copies sync.WaitGroup
	copyOneWay := func(to, from net.Conn) {
		if _, err := io.CopyBuffer(struct{ io.Writer }{to}, struct{ io.Reader }{from}, make([]byte, copyBufferSize)); err != nil {
			_ = to.Close()
			_ = from.Close()
			return
		}
		if half, ok := to.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}
	copies.Go(func() { copyOneWay(a, b) })
	copies.Go(func() { copyOneWay(b, a) })
	copies.Wait()
}

// datagramsJoin copies both ways until neither side sent for the idle time.
func datagramsJoin(a, b net.Conn) {
	var copies sync.WaitGroup
	copyOneWay := func(to, from net.Conn) {
		defer to.Close()   //nolint:errcheck
		defer from.Close() //nolint:errcheck
		datagram := make([]byte, datagramMax)
		for {
			deadline := time.Now().Add(udpIdleTimeout)
			if from.SetReadDeadline(deadline) != nil {
				return
			}
			length, err := from.Read(datagram)
			if err != nil {
				return
			}
			if _, err := to.Write(datagram[:length]); err != nil {
				return
			}
			// Traffic one way keeps the other way open too.
			_ = to.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		}
	}
	copies.Go(func() { copyOneWay(a, b) })
	copies.Go(func() { copyOneWay(b, a) })
	copies.Wait()
}
