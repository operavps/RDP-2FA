package audit

import "testing"

func TestParseRDPReconnectEvent(t *testing.T) {
	data := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>25</EventID><TimeCreated SystemTime="2026-10-28T17:47:11.7473369Z"/><EventRecordID>630</EventRecordID></System><UserData><EventXML xmlns="Event_NS"><User>TEST-SERVER\testuser</User><SessionID>3</SessionID><Address>203.0.113.42</Address></EventXML></UserData></Event>`)
	event, ok := ParseRDPSessionEvent(data)
	if !ok {
		t.Fatal("expected an RDP reconnect event")
	}
	if event.EventID != 25 || event.RecordID != 630 || event.Username != `TEST-SERVER\testuser` || event.Session != 3 || event.IP != "203.0.113.42" {
		t.Fatalf("unexpected RDP session event: %#v", event)
	}
}

func TestParseRDPSessionEventAcceptsRemoteLogonAndRejectsConsole(t *testing.T) {
	remote := []byte(`<Event><System><EventID>21</EventID><TimeCreated SystemTime="2026-10-28T17:47:11Z"/><EventRecordID>631</EventRecordID></System><UserData><EventXML><User>SERVER\alice</User><SessionID>4</SessionID><Address>2001:db8::45</Address></EventXML></UserData></Event>`)
	event, ok := ParseRDPSessionEvent(remote)
	if !ok || event.IP != "2001:db8::45" {
		t.Fatalf("expected remote IPv6 logon, got %#v, %v", event, ok)
	}
	local := []byte(`<Event><System><EventID>21</EventID><TimeCreated SystemTime="2026-10-28T17:47:11Z"/><EventRecordID>632</EventRecordID></System><UserData><EventXML><User>SERVER\alice</User><SessionID>4</SessionID><Address>LOCAL</Address></EventXML></UserData></Event>`)
	if _, ok := ParseRDPSessionEvent(local); ok {
		t.Fatal("console logon must not be reported as an RDP event")
	}
}

func TestParseRDPSessionReconnectWithoutAddress(t *testing.T) {
	data := []byte(`<Event><System><EventID>25</EventID><TimeCreated SystemTime="2026-10-28T17:47:11Z"/><EventRecordID>633</EventRecordID></System><UserData><EventXML><User>SERVER\alice</User><SessionID>4</SessionID><Address>LOCAL</Address></EventXML></UserData></Event>`)
	event, ok := ParseRDPSessionEvent(data)
	if !ok || event.IP != "unavailable" {
		t.Fatalf("expected reconnect with unavailable IP, got %#v, %v", event, ok)
	}
}
