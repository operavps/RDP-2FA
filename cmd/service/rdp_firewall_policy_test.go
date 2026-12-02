package main

import (
	"reflect"
	"testing"
)

func TestNormalizeAllowedIPsCanonicalizesAndDeduplicates(t *testing.T) {
	got, err := normalizeAllowedIPs([]string{"192.0.2.7/24", "192.0.2.0/24", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "2001:db8::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeAllowedIPs() = %#v, want %#v", got, want)
	}
}

func TestNormalizeAllowedIPsRejectsInvalidAndUnsafeNetworks(t *testing.T) {
	for _, input := range [][]string{{"not-an-ip"}, {"12.0.0.0/0"}, {"127.0.0.0/8"}, {"224.0.0.0/4"}, {"0.0.0.0"}} {
		if _, err := normalizeAllowedIPs(input); err == nil {
			t.Errorf("normalizeAllowedIPs(%v) unexpectedly succeeded", input)
		}
	}
}

func TestAddressAllowedByOriginalRequiresFullContainment(t *testing.T) {
	tests := []struct {
		name      string
		requested string
		original  map[string][]string
		want      bool
	}{
		{"any permits subnet", "192.0.2.0/24", map[string][]string{"rule": {"Any"}}, true},
		{"narrow subnet within original", "10.20.30.0/24", map[string][]string{"rule": {"10.20.0.0/16"}}, true},
		{"single address within original subnet", "10.20.3.4", map[string][]string{"rule": {"10.20.0.0/16"}}, true},
		{"wider subnet is denied", "10.20.0.0/15", map[string][]string{"rule": {"10.20.0.0/16"}}, false},
		{"different family is denied", "2001:db8::/64", map[string][]string{"rule": {"10.20.0.0/16"}}, false},
		{"unknown keyword is denied", "10.20.3.4", map[string][]string{"rule": {"LocalSubnet"}}, false},
		{"every rule must contain it", "10.20.3.4", map[string][]string{"one": {"Any"}, "two": {"10.0.0.0/8"}}, true},
		{"one restrictive rule denies it", "10.20.3.4", map[string][]string{"one": {"Any"}, "two": {"192.168.0.0/16"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := addressAllowedByOriginal(tt.requested, tt.original); got != tt.want {
				t.Fatalf("addressAllowedByOriginal(%q) = %v, want %v", tt.requested, got, tt.want)
			}
		})
	}
}
