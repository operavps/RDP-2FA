package audit

import (
	"encoding/xml"
	"net"
	"strconv"
	"strings"
	"time"
)

type remoteConnectionEvent struct {
	System struct {
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	UserData struct {
		EventXML struct {
			Param1 string `xml:"Param1"`
			Param2 string `xml:"Param2"`
			Param3 string `xml:"Param3"`
		} `xml:"EventXML"`
	} `xml:"UserData"`
}

type localSessionEvent struct {
	System struct {
		TimeCreated struct {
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

type remoteAddressEvent struct {
	Username string
	Domain   string
	Address  string
	Time     time.Time
}

func parseRemoteConnectionEvent(data []byte) (remoteAddressEvent, bool) {
	var event remoteConnectionEvent
	if err := xml.Unmarshal(data, &event); err != nil {
		return remoteAddressEvent{}, false
	}
	address := strings.TrimSpace(event.UserData.EventXML.Param3)
	parsed := net.ParseIP(strings.Trim(address, "[]"))
	if parsed == nil {
		return remoteAddressEvent{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, event.System.TimeCreated.SystemTime)
	if err != nil {
		return remoteAddressEvent{}, false
	}
	return remoteAddressEvent{
		Username: strings.TrimSpace(event.UserData.EventXML.Param1),
		Domain:   strings.TrimSpace(event.UserData.EventXML.Param2),
		Address:  parsed.String(),
		Time:     stamp.UTC(),
	}, true
}

func matchesAccount(event remoteAddressEvent, username string) bool {
	username = strings.TrimSpace(username)
	if at := strings.LastIndex(username, "\\"); at >= 0 {
		userDomain := username[:at]
		userName := username[at+1:]
		return strings.EqualFold(userName, event.Username) &&
			(event.Domain == "" || strings.EqualFold(userDomain, event.Domain))
	}
	if at := strings.LastIndex(username, "@"); at >= 0 {
		return strings.EqualFold(username[:at], event.Username) &&
			(event.Domain == "" || strings.EqualFold(username[at+1:], event.Domain))
	}
	return strings.EqualFold(username, event.Username)
}

func parseLocalSessionEvent(data []byte) (localSessionEvent, uint32, string, time.Time, bool) {
	var event localSessionEvent
	if err := xml.Unmarshal(data, &event); err != nil {
		return localSessionEvent{}, 0, "", time.Time{}, false
	}
	sessionID, err := strconv.ParseUint(strings.TrimSpace(event.UserData.EventXML.SessionID), 10, 32)
	if err != nil {
		return localSessionEvent{}, 0, "", time.Time{}, false
	}
	address := strings.TrimSpace(event.UserData.EventXML.Address)
	parsed := net.ParseIP(strings.Trim(address, "[]"))
	if parsed == nil {
		return event, uint32(sessionID), "", time.Time{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, event.System.TimeCreated.SystemTime)
	if err != nil {
		return event, uint32(sessionID), "", time.Time{}, false
	}
	return event, uint32(sessionID), parsed.String(), stamp.UTC(), true
}

func matchesSessionAccount(event localSessionEvent, username string) bool {
	name := strings.TrimSpace(event.UserData.EventXML.User)
	if slash := strings.LastIndex(name, "\\"); slash >= 0 {
		return matchesAccount(remoteAddressEvent{Username: name[slash+1:], Domain: name[:slash]}, username)
	}
	return matchesAccount(remoteAddressEvent{Username: name}, username)
}
