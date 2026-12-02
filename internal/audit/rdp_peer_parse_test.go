package audit

import (
	"testing"
	"time"
)

func TestParseRemoteConnectionEvent(t *testing.T) {
	xml := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><TimeCreated SystemTime="2026-10-27T14:05:00.0000000Z"/></System><UserData><EventXML><Param1>Administrator</Param1><Param2>SERVER</Param2><Param3>203.0.113.45</Param3></EventXML></UserData></Event>`)
	event, ok := parseRemoteConnectionEvent(xml)
	if !ok {
		t.Fatal("failed to parse Remote Desktop connection event")
	}
	if event.Username != "Administrator" || event.Domain != "SERVER" || event.Address != "203.0.113.45" {
		t.Fatalf("parsed unexpected event: %#v", event)
	}
	if event.Time.UTC().Format(time.RFC3339) != "2026-10-27T14:05:00Z" {
		t.Fatalf("unexpected timestamp: %s", event.Time)
	}
	if !matchesAccount(event, `SERVER\Administrator`) || matchesAccount(event, `OTHER\Administrator`) {
		t.Fatal("account correlation did not match expected account and domain")
	}
}

func TestParseRemoteConnectionEventRejectsMissingOrInvalidAddress(t *testing.T) {
	for _, value := range []string{`<Event/>`, `<Event><System><TimeCreated SystemTime="bad"/></System><UserData><EventXML><Param3>not-an-ip</Param3></EventXML></UserData></Event>`} {
		if _, ok := parseRemoteConnectionEvent([]byte(value)); ok {
			t.Fatalf("accepted invalid event %q", value)
		}
	}
}

func TestParseLocalSessionEventAndSessionMatch(t *testing.T) {
	xml := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><TimeCreated SystemTime="2026-10-27T14:05:00.0000000Z"/></System><UserData><EventXML><User>SERVER\alice</User><SessionID>4</SessionID><Address>203.0.113.45</Address></EventXML></UserData></Event>`)
	event, sessionID, address, stamp, ok := parseLocalSessionEvent(xml)
	if !ok || sessionID != 4 || address != "203.0.113.45" || stamp.IsZero() {
		t.Fatalf("parsed event = %#v, session %d, address %q, timestamp %v, valid %v", event, sessionID, address, stamp, ok)
	}
	if !matchesSessionAccount(event, `SERVER\alice`) || matchesSessionAccount(event, `OTHER\alice`) {
		t.Fatal("session account matching did not check the domain")
	}
}

func TestParseLocalSessionEventSupportsIPv6(t *testing.T) {
	xml := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><TimeCreated SystemTime="2026-10-27T14:05:00.0000000Z"/></System><UserData><EventXML><User>SERVER\alice</User><SessionID>4</SessionID><Address>2001:db8::45</Address></EventXML></UserData></Event>`)
	event, sessionID, address, _, ok := parseLocalSessionEvent(xml)
	if !ok || sessionID != 4 || address != "2001:db8::45" || !matchesSessionAccount(event, `SERVER\alice`) {
		t.Fatalf("parsed IPv6 event = %#v, session %d, address %q, valid %v", event, sessionID, address, ok)
	}
}
