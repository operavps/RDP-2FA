//go:build windows

package audit

import (
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestRDPClientAddressReadsWindowsEventLogWhenAvailable(t *testing.T) {
	username := os.Getenv("USERNAME")
	if username == "" {
		t.Skip("current Windows account name is unavailable")
	}
	address := RDPClientAddress(username, 24*time.Hour)
	if address == "unavailable" {
		t.Skip("no matching recent Remote Desktop authentication event is available")
	}
	if net.ParseIP(address) == nil {
		t.Fatalf("Remote Desktop event reader returned an invalid address")
	}
}

func TestRDPSessionClientAddressMatchesSessionEventWhenConfigured(t *testing.T) {
	sessionText := os.Getenv("RDP2FA_TEST_SESSION_ID")
	if sessionText == "" {
		t.Skip("set RDP2FA_TEST_SESSION_ID to a Windows RDP session with an LSM event")
	}
	sessionID, err := strconv.ParseUint(sessionText, 10, 32)
	if err != nil {
		t.Fatal("RDP2FA_TEST_SESSION_ID is not a valid session ID")
	}
	username := os.Getenv("RDP2FA_TEST_USERNAME")
	if username == "" {
		username = os.Getenv("USERNAME")
	}
	if username == "" {
		t.Skip("current Windows account name is unavailable")
	}
	address := RDPSessionClientAddress(username, uint32(sessionID), 30*24*time.Hour)
	if address == "unavailable" {
		t.Skip("no matching Local Session Manager event is available")
	}
	if net.ParseIP(address) == nil {
		t.Fatal("Local Session Manager returned an invalid session address")
	}
}
