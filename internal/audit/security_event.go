package audit

import (
	"encoding/xml"
	"net"
	"strconv"
	"strings"
	"time"
)

// SecurityLogonEvent is a normalized Windows Security logon record. It keeps
// only the metadata needed by the RDP login audit view.
type SecurityLogonEvent struct {
	RecordID  uint64
	EventID   uint16
	Time      time.Time
	SID       string
	Username  string
	IP        string
	LogonType uint32
}

type securityEventXML struct {
	System struct {
		EventID       uint16 `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// ParseSecurityLogonEvent accepts only successful/failed RemoteInteractive
// Windows logons (event IDs 4624/4625, logon type 10).
func ParseSecurityLogonEvent(data []byte) (SecurityLogonEvent, bool) {
	var raw securityEventXML
	if xml.Unmarshal(data, &raw) != nil || (raw.System.EventID != 4624 && raw.System.EventID != 4625) || raw.System.EventRecordID == 0 {
		return SecurityLogonEvent{}, false
	}
	values := make(map[string]string, len(raw.EventData.Data))
	for _, field := range raw.EventData.Data {
		values[field.Name] = strings.TrimSpace(field.Value)
	}
	logonType, err := strconv.ParseUint(values["LogonType"], 10, 32)
	if err != nil || logonType != 10 {
		return SecurityLogonEvent{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, raw.System.TimeCreated.SystemTime)
	if err != nil {
		return SecurityLogonEvent{}, false
	}
	username := values["TargetUserName"]
	if username == "" || username == "-" || strings.HasSuffix(username, "$") {
		return SecurityLogonEvent{}, false
	}
	address := strings.Trim(values["IpAddress"], "[]")
	if ip := net.ParseIP(address); ip != nil {
		address = ip.String()
	} else {
		address = "unavailable"
	}
	return SecurityLogonEvent{
		RecordID:  raw.System.EventRecordID,
		EventID:   raw.System.EventID,
		Time:      stamp.UTC(),
		SID:       values["TargetUserSid"],
		Username:  username,
		IP:        address,
		LogonType: uint32(logonType),
	}, true
}
