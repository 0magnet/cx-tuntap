package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// captureMark is on every packet cx-tuntap sends itself, so the capture
// rules leave it on the normal routes. captureTable holds the captured route.
const (
	captureMark     = 0x63787474
	captureTable    = 25460
	capturePriority = 25460
)

// adapter is the TUN interface and the routes that send traffic into it.
// The kernel removes the interface and its routes when the file closes.
type adapter struct {
	adapterFile int
	adapterLink netlink.Link
	adapterMTU  int
	rules       []*netlink.Rule
}

func adapterOpen(name string, address netip.Prefix, mtu int) (*adapter, error) {
	file, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(file)
		return nil, fmt.Errorf("adapter name %q: %w", name, err)
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(file, unix.TUNSETIFF, request); err != nil {
		_ = unix.Close(file)
		return nil, fmt.Errorf("make the adapter %s (this needs CAP_NET_ADMIN): %w", name, err)
	}
	a := &adapter{adapterFile: file, adapterMTU: mtu}
	if err := a.configure(name, address); err != nil {
		_ = unix.Close(file)
		return nil, err
	}
	return a, nil
}

func (a *adapter) configure(name string, address netip.Prefix) error {
	if err := unix.SetNonblock(a.adapterFile, true); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	a.adapterLink = link
	if err := netlink.LinkSetMTU(link, a.adapterMTU); err != nil {
		return fmt.Errorf("set the MTU: %w", err)
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: prefixIPNet(address)}); err != nil {
		return fmt.Errorf("set the address %s: %w", address, err)
	}
	return netlink.LinkSetUp(link)
}

// captureStart sends everything into the adapter but the marked packets and
// the networks that have a route of their own in the main table.
func (a *adapter) captureStart() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET6 && !ipv6Enabled() {
			continue
		}
		everything := "0.0.0.0/0"
		if family == unix.AF_INET6 {
			everything = "::/0"
		}
		_, destination, err := net.ParseCIDR(everything)
		if err != nil {
			return err
		}
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: a.adapterLink.Attrs().Index, Dst: destination, Table: captureTable,
		}); err != nil {
			return fmt.Errorf("add the captured route: %w", err)
		}
		connected := netlink.NewRule()
		connected.Family, connected.Priority = family, capturePriority
		connected.Table, connected.SuppressPrefixlen = unix.RT_TABLE_MAIN, 0
		captured := netlink.NewRule()
		captured.Family, captured.Priority = family, capturePriority+1
		captured.Table, captured.Mark, captured.Invert = captureTable, captureMark, true
		for _, rule := range []*netlink.Rule{connected, captured} {
			if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("add the capture rule: %w", err)
			}
			a.rules = append(a.rules, rule)
		}
	}
	return nil
}

func (a *adapter) close() error {
	var failures []error
	for _, rule := range a.rules {
		failures = append(failures, netlink.RuleDel(rule))
	}
	failures = append(failures, unix.Close(a.adapterFile))
	return errors.Join(failures...)
}

func prefixIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   prefix.Addr().AsSlice(),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

func ipv6Enabled() bool {
	text, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil && strings.TrimSpace(string(text)) == "0"
}

// reversePathStrict says whether the kernel drops the replies to marked
// packets: strict rp_filter looks the sender up without the mark.
func reversePathStrict() bool {
	text, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	return err == nil && strings.TrimSpace(string(text)) == "1"
}
