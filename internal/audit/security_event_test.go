package audit

import (
	"strings"
	"testing"
)

func TestParseSecurityRDPLogonEvents(t *testing.T) {
	data := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID><TimeCreated SystemTime="2026-10-28T17:00:00.123Z"/><EventRecordID>98</EventRecordID></System><EventData><Data Name="TargetUserSid">S-1-5-21-1</Data><Data Name="TargetUserName">Administrator</Data><Data Name="TargetDomainName">SERVER</Data><Data Name="LogonType">10</Data><Data Name="IpAddress">2001:db8::5</Data></EventData></Event>`)
	event, ok := ParseSecurityLogonEvent(data)
	if !ok {
		t.Fatal("expected an RDP logon event")
	}
	if event.EventID != 4624 || event.RecordID != 98 || event.Username != "Administrator" || event.SID != "S-1-5-21-1" || event.IP != "2001:db8::5" || event.LogonType != 10 {
		t.Fatalf("unexpected event: %#v", event)
	}
}

func TestParseSecurityRDPLogonRejectsNonRDPAndUnknownIP(t *testing.T) {
	base := `<Event><System><EventID>4625</EventID><TimeCreated SystemTime="2026-10-28T17:00:00Z"/><EventRecordID>99</EventRecordID></System><EventData><Data Name="TargetUserName">user</Data><Data Name="LogonType">%s</Data><Data Name="IpAddress">-</Data></EventData></Event>`
	if _, ok := ParseSecurityLogonEvent([]byte(strings.ReplaceAll(base, "%s", "3"))); ok {
		t.Fatal("network logon should not be treated as RDP interactive")
	}
	event, ok := ParseSecurityLogonEvent([]byte(strings.ReplaceAll(base, "%s", "10")))
	if !ok || event.EventID != 4625 || event.IP != "unavailable" {
		t.Fatalf("unexpected parsed failure event: %#v, %v", event, ok)
	}
}
