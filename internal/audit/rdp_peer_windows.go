//go:build windows

package audit

import (
	"errors"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi   = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery  = wevtapi.NewProc("EvtQuery")
	evtNext   = wevtapi.NewProc("EvtNext")
	evtRender = wevtapi.NewProc("EvtRender")
	evtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXml        = 1
	ambiguousAddressWindow   = 5 * time.Minute
)

// RDPClientAddress reads the server-side Remote Desktop authentication event.
// WTS_CLIENT_ADDRESS is intentionally not used because it is reported by the
// client and can differ from the network address that reached this server.
func RDPClientAddress(username string, maxAge time.Duration) string {
	if strings.TrimSpace(username) == "" {
		return "unavailable"
	}
	if err := wevtapi.Load(); err != nil {
		return "unavailable"
	}
	queryText, err := windows.UTF16PtrFromString("*[System[(EventID=1149) and TimeCreated[timediff(@SystemTime) <= 86400000]]]")
	if err != nil {
		return "unavailable"
	}
	channel, _ := windows.UTF16PtrFromString("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational")
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryReverseDirection)
	if query == 0 {
		_ = callErr
		return "unavailable"
	}
	defer evtClose.Call(query)

	cutoff := time.Now().UTC().Add(-maxAge)
	var selected remoteAddressEvent
	var selectedIP string
	for count := 0; count < 128; count++ {
		var eventHandle uintptr
		var returned uint32
		ok, _, _ := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 || returned == 0 {
			break
		}
		event, renderErr := renderEvent(eventHandle)
		evtClose.Call(eventHandle)
		if renderErr != nil {
			continue
		}
		parsed, valid := parseRemoteConnectionEvent(event)
		if !valid || !matchesAccount(parsed, username) || parsed.Time.Before(cutoff) {
			continue
		}
		if selected.Time.IsZero() {
			selected = parsed
			selectedIP = parsed.Address
			continue
		}
		if selected.Time.Sub(parsed.Time) <= ambiguousAddressWindow && parsed.Address != selectedIP {
			return "unavailable"
		}
		if parsed.Time.After(selected.Time) {
			selected = parsed
			selectedIP = parsed.Address
		}
	}
	if selected.Time.IsZero() {
		return "unavailable"
	}
	return selectedIP
}

// RDPSessionClientAddress resolves the most recent server-recorded address for
// a specific RDP session from Local Session Manager events 21 (logon) and 25
// (reconnect). Unlike WTS_CLIENT_ADDRESS, these events are keyed by session ID.
func RDPSessionClientAddress(username string, sessionID uint32, maxAge time.Duration) string {
	if strings.TrimSpace(username) == "" || sessionID == 0 || maxAge <= 0 {
		return "unavailable"
	}
	if err := wevtapi.Load(); err != nil {
		return "unavailable"
	}
	queryText, err := windows.UTF16PtrFromString("*[System[((EventID=21 or EventID=25)) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]")
	if err != nil {
		return "unavailable"
	}
	channel, _ := windows.UTF16PtrFromString("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryReverseDirection)
	if query == 0 {
		_ = callErr
		return "unavailable"
	}
	defer evtClose.Call(query)

	cutoff := time.Now().UTC().Add(-maxAge)
	for count := 0; count < 256; count++ {
		var eventHandle uintptr
		var returned uint32
		ok, _, _ := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 || returned == 0 {
			break
		}
		event, renderErr := renderEvent(eventHandle)
		evtClose.Call(eventHandle)
		if renderErr != nil {
			continue
		}
		parsed, parsedID, address, timestamp, valid := parseLocalSessionEvent(event)
		if valid && parsedID == sessionID && timestamp.After(cutoff) && matchesSessionAccount(parsed, username) {
			return address
		}
	}
	return "unavailable"
}

func renderEvent(event uintptr) ([]byte, error) {
	var used uint32
	var properties uint32
	ok, _, callErr := evtRender.Call(0, event, evtRenderEventXml, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok != 0 || used == 0 || (!errors.Is(callErr, syscall.Errno(122)) && callErr != syscall.Errno(122)) {
		return nil, callErr
	}
	buffer := make([]uint16, (used+1)/2)
	ok, _, callErr = evtRender.Call(0, event, evtRenderEventXml, uintptr(used), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok == 0 {
		return nil, callErr
	}
	return []byte(windows.UTF16ToString(buffer)), nil
}
