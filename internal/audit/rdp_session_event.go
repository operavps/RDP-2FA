package audit

import (
	"encoding/xml"
	"net"
	"strconv"
	"strings"
	"time"
)

// RDPSessionEvent is a successful Remote Desktop logon or reconnect reported
// by TerminalServices-LocalSessionManager. Event 25 is especially important:
// reconnects to an existing session do not always produce Security 4624 type
// 10 events.
type RDPSessionEvent struct {
	RecordID uint64
	EventID  uint16
	Time     time.Time
	Username string
	Session  uint32
	IP       string
}

type rdpSessionEventXML struct {
	System struct {
		EventID       uint16 `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	UserData struct {
		EventXML struct {
			User      string `xml:"User"`
			SessionID string `xml:"SessionID"`
			Address   string `xml:"Address"`
		} `xml:"EventXML"`
	} `xml:"UserData"`
}

// ParseRDPSessionEvent accepts successful session logon/reconnect events. A
// local-console event 21 has Address=LOCAL and is excluded.
func ParseRDPSessionEvent(data []byte) (RDPSessionEvent, bool) {
	var raw rdpSessionEventXML
	if xml.Unmarshal(data, &raw) != nil || (raw.System.EventID != 21 && raw.System.EventID != 25) || raw.System.EventRecordID == 0 {
		return RDPSessionEvent{}, false
	}
	username := strings.TrimSpace(raw.UserData.EventXML.User)
	if username == "" {
		return RDPSessionEvent{}, false
	}
	sessionID, err := strconv.ParseUint(strings.TrimSpace(raw.UserData.EventXML.SessionID), 10, 32)
	if err != nil || sessionID == 0 {
		return RDPSessionEvent{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, raw.System.TimeCreated.SystemTime)
	if err != nil {
		return RDPSessionEvent{}, false
	}
	address := strings.TrimSpace(raw.UserData.EventXML.Address)
	if ip := net.ParseIP(strings.Trim(address, "[]")); ip != nil {
		address = ip.String()
	} else if raw.System.EventID == 21 {
		return RDPSessionEvent{}, false
	} else {
		address = "unavailable"
	}
	return RDPSessionEvent{
		RecordID: raw.System.EventRecordID,
		EventID:  raw.System.EventID,
		Time:     stamp.UTC(),
		Username: username,
		Session:  uint32(sessionID),
		IP:       address,
	}, true
}
