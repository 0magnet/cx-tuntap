package main

import (
	"context"
	"net/netip"
	"strings"
)

// prefixList is a flag that takes an address or a network, many times.
type prefixList []netip.Prefix

func (l *prefixList) String() string {
	var words []string
	for _, prefix := range *l {
		words = append(words, prefix.String())
	}
	return strings.Join(words, ",")
}

// Set adds one address or network. The flag package calls it.
func (l *prefixList) Set(text string) error {
	if address, err := netip.ParseAddr(text); err == nil {
		*l = append(*l, netip.PrefixFrom(address, address.BitLen()))
		return nil
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return err
	}
	*l = append(*l, prefix.Masked())
	return nil
}

func (l prefixList) contains(address netip.Addr) bool {
	for _, prefix := range l {
		if prefix.Contains(address.Unmap()) {
			return true
		}
	}
	return false
}

// decider says what happens to a flow: the deny list first, then the allow
// list, then the CX program, then the default.
type decider struct {
	denied         prefixList
	allowed        prefixList
	program        *questioner
	defaultVerdict verdict
}

// decide returns the verdict and who gave it.
func (d *decider) decide(ctx context.Context, f flow) (verdict, string) {
	destination := f.flowDestination.Addr()
	if d.denied.contains(destination) {
		return verdict{verdictPlace: verdictBlock}, "deny"
	}
	if d.allowed.contains(destination) {
		return verdict{verdictPlace: verdictAccept}, "allow"
	}
	if d.program != nil {
		if v, answered := d.program.ask(ctx, f); answered {
			if v.verdictPlace == verdictForward && d.denied.contains(v.verdictTarget.Addr()) {
				return verdict{verdictPlace: verdictBlock}, "deny"
			}
			return v, "program"
		}
	}
	return d.defaultVerdict, "default"
}
