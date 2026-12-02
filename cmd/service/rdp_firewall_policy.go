package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// normalizeAllowedIPs accepts individual addresses and CIDR networks. CIDRs
// are stored in their canonical network form so duplicate checks and Windows
// Firewall requests use a stable representation.
func normalizeAllowedIPs(input []string) ([]string, error) {
	seen := make(map[string]bool, len(input))
	addresses := make([]string, 0, len(input))
	for _, value := range input {
		canonical, candidate, err := parseAllowedNetwork(value)
		if err != nil {
			return nil, fmt.Errorf("%q is not a usable IPv4/IPv6 address or subnet", value)
		}
		if candidate.IP.IsUnspecified() || candidate.IP.IsMulticast() || candidate.IP.IsLoopback() {
			return nil, fmt.Errorf("%q is not a usable IPv4/IPv6 address or subnet", value)
		}
		if !seen[canonical] {
			seen[canonical] = true
			addresses = append(addresses, canonical)
		}
	}
	sort.Strings(addresses)
	return addresses, nil
}

func parseAllowedNetwork(value string) (string, *net.IPNet, error) {
	value = strings.TrimSpace(value)
	if ip := net.ParseIP(value); ip != nil {
		bits := 128
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
			bits = 32
		}
		mask := net.CIDRMask(bits, bits)
		return ip.String(), &net.IPNet{IP: ip, Mask: mask}, nil
	}
	ip, network, err := net.ParseCIDR(value)
	if err != nil {
		return "", nil, err
	}
	if ip.To4() != nil {
		ip = ip.To4()
	} else {
		ip = ip.To16()
	}
	if network.IP.To4() != nil {
		network.IP = network.IP.To4()
	}
	prefix, bits := network.Mask.Size()
	if prefix <= 0 || (bits != 32 && bits != 128) {
		return "", nil, fmt.Errorf("subnet prefix must be between 1 and %d", bits)
	}
	return network.String(), network, nil
}

// addressAllowedByOriginal only permits an allow-list entry when every
// firewall rule's original remote-address scope contains the full requested
// address or subnet. Unknown keywords are denied conservatively.
func addressAllowedByOriginal(address string, originals map[string][]string) bool {
	_, requested, err := parseAllowedNetwork(address)
	if err != nil || len(originals) == 0 {
		return false
	}
	for _, allowed := range originals {
		matched := false
		for _, value := range allowed {
			value = strings.TrimSpace(value)
			if strings.EqualFold(value, "Any") {
				matched = true
				break
			}
			_, parent, err := parseAllowedNetwork(value)
			if err == nil && networkContainsNetwork(parent, requested) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func networkContainsNetwork(parent, child *net.IPNet) bool {
	parentPrefix, parentBits := parent.Mask.Size()
	childPrefix, childBits := child.Mask.Size()
	if parentBits != childBits || parentPrefix > childPrefix {
		return false
	}
	return parent.Contains(child.IP)
}
