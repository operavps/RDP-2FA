//go:build windows

package audit

import (
	"encoding/xml"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const securityChannel = "Security"

type securitySystemRecord struct {
	System struct {
		EventRecordID uint64 `xml:"EventRecordID"`
	} `xml:"System"`
}

// LatestSecurityRecordID gets the newest 4624/4625 event ID for first-start
// baselining, avoiding import of unrelated historical login activity.
func LatestSecurityRecordID() (uint64, error) {
	if err := wevtapi.Load(); err != nil {
		return 0, err
	}
	queryText, err := windows.UTF16PtrFromString("*[System[(EventID=4624 or EventID=4625)]]")
	if err != nil {
		return 0, err
	}
	channel, _ := windows.UTF16PtrFromString(securityChannel)
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryReverseDirection)
	if query == 0 {
		return 0, fmt.Errorf("query Windows Security log: %w", callErr)
	}
	defer evtClose.Call(query)
	var eventHandle uintptr
	var returned uint32
	ok, _, callErr := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 || returned == 0 {
		if errno, yes := callErr.(syscall.Errno); yes && errno == syscall.Errno(259) { // ERROR_NO_MORE_ITEMS
			return 0, nil
		}
		if callErr == nil {
			return 0, nil
		}
		return 0, fmt.Errorf("read newest Windows Security event: %w", callErr)
	}
	defer evtClose.Call(eventHandle)
	data, err := renderEvent(eventHandle)
	if err != nil {
		return 0, err
	}
	var record securitySystemRecord
	if err := xml.Unmarshal(data, &record); err != nil {
		return 0, err
	}
	return record.System.EventRecordID, nil
}

// SecurityLogonsAfter reads a bounded chronological batch after recordID and
// returns the newest consumed record ID, including events rejected by the RDP
// parser so the collector does not repeatedly scan them.
func SecurityLogonsAfter(recordID uint64, limit int) ([]SecurityLogonEvent, uint64, bool, error) {
	if err := wevtapi.Load(); err != nil {
		return nil, recordID, false, err
	}
	if limit <= 0 || limit > 1024 {
		limit = 256
	}
	queryString := fmt.Sprintf("*[System[(EventID=4624 or EventID=4625) and EventRecordID > %d]]", recordID)
	queryText, err := windows.UTF16PtrFromString(queryString)
	if err != nil {
		return nil, recordID, false, err
	}
	channel, _ := windows.UTF16PtrFromString(securityChannel)
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryForwardDirection)
	if query == 0 {
		return nil, recordID, false, fmt.Errorf("query Windows Security log: %w", callErr)
	}
	defer evtClose.Call(query)
	events := make([]SecurityLogonEvent, 0, limit)
	lastID := recordID
	more := false
	for count := 0; count < limit; count++ {
		var eventHandle uintptr
		var returned uint32
		ok, _, callErr := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 || returned == 0 {
			if errno, yes := callErr.(syscall.Errno); yes && errno == syscall.Errno(259) {
				break
			}
			if callErr == nil {
				break
			}
			return events, lastID, false, fmt.Errorf("read Windows Security log: %w", callErr)
		}
		data, renderErr := renderEvent(eventHandle)
		evtClose.Call(eventHandle)
		if renderErr != nil {
			return events, lastID, false, renderErr
		}
		var system securitySystemRecord
		if xml.Unmarshal(data, &system) == nil && system.System.EventRecordID > lastID {
			lastID = system.System.EventRecordID
		}
		if event, valid := ParseSecurityLogonEvent(data); valid {
			events = append(events, event)
		}
		if count == limit-1 {
			more = true
		}
	}
	return events, lastID, more, nil
}

// LatestRDPSessionRecordID provides the first-start baseline for Local Session
// Manager events so enabling RDP-2FA does not import unrelated old sessions.
func LatestRDPSessionRecordID() (uint64, error) {
	return latestRecordID("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "*[System[(EventID=21 or EventID=25)]]")
}

// FirstRDPSessionRecordIDAfter finds the oldest retained session logon or
// reconnect since the supplied timestamp. It lets an upgraded collector catch
// up from the last app-recorded RDP login without importing older history.
func FirstRDPSessionRecordIDAfter(timestamp time.Time) (uint64, bool, error) {
	delta := time.Since(timestamp)
	if delta < 0 {
		return 0, false, nil
	}
	milliseconds := delta.Milliseconds()
	queryString := fmt.Sprintf("*[System[(EventID=21 or EventID=25) and TimeCreated[timediff(@SystemTime) <= %d]]]", milliseconds)
	queryText, err := windows.UTF16PtrFromString(queryString)
	if err != nil {
		return 0, false, err
	}
	channel, err := windows.UTF16PtrFromString("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
	if err != nil {
		return 0, false, err
	}
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryForwardDirection)
	if query == 0 {
		return 0, false, fmt.Errorf("query Local Session Manager events since app log: %w", callErr)
	}
	defer evtClose.Call(query)
	var eventHandle uintptr
	var returned uint32
	ok, _, callErr := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 || returned == 0 {
		if errno, yes := callErr.(syscall.Errno); yes && errno == syscall.Errno(259) {
			return 0, false, nil
		}
		if callErr == nil {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("read earliest recent Local Session Manager event: %w", callErr)
	}
	defer evtClose.Call(eventHandle)
	data, err := renderEvent(eventHandle)
	if err != nil {
		return 0, false, err
	}
	var record securitySystemRecord
	if err := xml.Unmarshal(data, &record); err != nil {
		return 0, false, err
	}
	if record.System.EventRecordID == 0 {
		return 0, false, nil
	}
	return record.System.EventRecordID, true, nil
}

// RDPSessionLogonsAfter reads successful RDP session logon/reconnect records
// after the persistent Local Session Manager channel checkpoint.
func RDPSessionLogonsAfter(recordID uint64, limit int) ([]RDPSessionEvent, uint64, bool, error) {
	return rdpSessionEventsAfter(recordID, limit)
}

func latestRecordID(channelName, query string) (uint64, error) {
	if err := wevtapi.Load(); err != nil {
		return 0, err
	}
	queryText, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}
	channel, err := windows.UTF16PtrFromString(channelName)
	if err != nil {
		return 0, err
	}
	queryHandle, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryReverseDirection)
	if queryHandle == 0 {
		return 0, fmt.Errorf("query Windows event channel %s: %w", channelName, callErr)
	}
	defer evtClose.Call(queryHandle)
	var eventHandle uintptr
	var returned uint32
	ok, _, callErr := evtNext.Call(queryHandle, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 || returned == 0 {
		if errno, yes := callErr.(syscall.Errno); yes && errno == syscall.Errno(259) {
			return 0, nil
		}
		if callErr == nil {
			return 0, nil
		}
		return 0, fmt.Errorf("read newest event from %s: %w", channelName, callErr)
	}
	defer evtClose.Call(eventHandle)
	data, err := renderEvent(eventHandle)
	if err != nil {
		return 0, err
	}
	var record securitySystemRecord
	if err := xml.Unmarshal(data, &record); err != nil {
		return 0, err
	}
	return record.System.EventRecordID, nil
}

func rdpSessionEventsAfter(recordID uint64, limit int) ([]RDPSessionEvent, uint64, bool, error) {
	if err := wevtapi.Load(); err != nil {
		return nil, recordID, false, err
	}
	if limit <= 0 || limit > 1024 {
		limit = 256
	}
	queryString := fmt.Sprintf("*[System[(EventID=21 or EventID=25) and EventRecordID > %d]]", recordID)
	queryText, err := windows.UTF16PtrFromString(queryString)
	if err != nil {
		return nil, recordID, false, err
	}
	channel, err := windows.UTF16PtrFromString("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
	if err != nil {
		return nil, recordID, false, err
	}
	query, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(queryText)), evtQueryChannelPath|evtQueryForwardDirection)
	if query == 0 {
		return nil, recordID, false, fmt.Errorf("query Local Session Manager events: %w", callErr)
	}
	defer evtClose.Call(query)
	events := make([]RDPSessionEvent, 0, limit)
	lastID := recordID
	more := false
	for count := 0; count < limit; count++ {
		var eventHandle uintptr
		var returned uint32
		ok, _, callErr := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&eventHandle)), 0, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 || returned == 0 {
			if errno, yes := callErr.(syscall.Errno); yes && errno == syscall.Errno(259) {
				break
			}
			if callErr == nil {
				break
			}
			return events, lastID, false, fmt.Errorf("read Local Session Manager events: %w", callErr)
		}
		data, renderErr := renderEvent(eventHandle)
		evtClose.Call(eventHandle)
		if renderErr != nil {
			return events, lastID, false, renderErr
		}
		var system securitySystemRecord
		if xml.Unmarshal(data, &system) == nil && system.System.EventRecordID > lastID {
			lastID = system.System.EventRecordID
		}
		if event, valid := ParseRDPSessionEvent(data); valid {
			events = append(events, event)
		}
		if count == limit-1 {
			more = true
		}
	}
	return events, lastID, more, nil
}
