package main

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestVerdictParse(t *testing.T) {
	for text, wanted := range map[string]string{
		"accept":                  "accept invalid AddrPort",
		"block":                   "block invalid AddrPort",
		"process 8080":            "process 127.0.0.1:8080",
		"forward 192.0.2.7 8443":  "forward 192.0.2.7:8443",
		"socks5 127.0.0.1 1080":   "socks5 127.0.0.1:1080",
		"":                        "",
		"accept 1":                "",
		"process 0":               "",
		"process 70000":           "",
		"forward example.com 443": "",
		"drop":                    "",
	} {
		v, err := verdictParse(strings.Fields(text))
		if got := string(v.verdictPlace) + " " + v.verdictTarget.String(); err == nil && got != wanted || (err == nil) != (wanted != "") {
			t.Errorf("%q: %s, %v", text, got, err)
		}
	}
}

func TestDeciderOrder(t *testing.T) {
	var denied, allowed prefixList
	for list, text := range map[*prefixList]string{&denied: "10.0.0.9", &allowed: "10.0.0.0/8"} {
		if err := list.Set(text); err != nil {
			t.Fatal(err)
		}
	}
	d := &decider{denied: denied, allowed: allowed, defaultVerdict: verdict{verdictPlace: verdictBlock}}
	for address, wanted := range map[string]string{"10.0.0.9": "deny", "10.0.0.8": "allow", "192.0.2.1": "default"} {
		_, who := d.decide(context.Background(), flow{flowDestination: netip.AddrPortFrom(netip.MustParseAddr(address), 80)})
		if who != wanted {
			t.Errorf("%s: %s, not %s", address, who, wanted)
		}
	}
}

// TestQuestionerAnswers gives a program that answers, one that says nothing
// and one that ended.
func TestQuestionerAnswers(t *testing.T) {
	q := questionerNew(io.Discard, 200*time.Millisecond)
	input, inputWriter := io.Pipe()
	go q.questionsWrite(t.Context(), inputWriter)
	f := flow{"tcp", netip.MustParseAddrPort("10.10.0.2:5000"), netip.MustParseAddrPort("192.0.2.1:443")}
	go func() {
		line := make([]byte, 200)
		length, _ := input.Read(line) //nolint:errcheck
		if got := string(line[:length]); got != "ask 1 out tcp 10.10.0.2 5000 192.0.2.1 443\n" {
			t.Errorf("question %q", got)
		}
		q.answerTake("1 forward 192.0.2.7 8443")
		_, _ = io.Copy(io.Discard, input) //nolint:errcheck
	}()
	if v, answered := q.ask(t.Context(), f); !answered || v.verdictTarget.String() != "192.0.2.7:8443" {
		t.Errorf("answer %v %t", v, answered)
	}
	if _, answered := q.ask(t.Context(), f); answered {
		t.Error("an answer that never came")
	}
	close(q.ended)
	began := time.Now()
	if _, answered := q.ask(t.Context(), f); answered || time.Since(began) > 100*time.Millisecond {
		t.Error("waited for a program that ended")
	}
}

// TestDNSExchangeSocks5 asks a DNS server over TCP through a SOCKS5 proxy.
func TestDNSExchangeSocks5(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close() //nolint:errcheck
	asked := make(chan []byte, 1)
	go func() {
		connection, err := proxy.Accept()
		if err != nil {
			return
		}
		defer connection.Close() //nolint:errcheck
		request := make([]byte, 3+10)
		_, _ = io.ReadFull(connection, request[:3])                   //nolint:errcheck
		_, _ = connection.Write([]byte{5, 0})                         //nolint:errcheck
		_, _ = io.ReadFull(connection, request[3:])                   //nolint:errcheck
		_, _ = connection.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		message := make([]byte, 2+4)
		_, _ = io.ReadFull(connection, message) //nolint:errcheck
		asked <- append(request, message...)
		_, _ = connection.Write(append(binary.BigEndian.AppendUint16(nil, 3), "yes"...)) //nolint:errcheck
	}()
	relay := &verdictRelay{log: log.New(io.Discard, "", 0)}
	v := verdict{verdictSocks5, netip.MustParseAddrPort(proxy.Addr().String())}
	answer, err := relay.dnsExchange(t.Context(), v, netip.MustParseAddrPort("9.9.9.9:53"), []byte{0, 4, 'n', 'a', 'm', 'e'})
	if err != nil {
		t.Skipf("the mark of the socket needs CAP_NET_ADMIN: %v", err)
	}
	if string(answer) != "yes" {
		t.Errorf("answer %q", answer)
	}
	if got := string(<-asked); got != "\x05\x01\x00\x05\x01\x00\x01\x09\x09\x09\x09\x00\x35\x00\x04name" {
		t.Errorf("request %q", got)
	}
}
