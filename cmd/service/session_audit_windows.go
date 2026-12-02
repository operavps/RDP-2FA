//go:build windows

package main

import (
	"errors"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"rdp-2fa/internal/audit"
	"rdp-2fa/internal/storage"
)

func runRDPSessionAuditCollector(store storage.Store) {
	root := programDataRoot()
	cursor, exists, cursorErr := audit.LoadSessionCursor(root)
	needsBaseline := !exists || cursorErr != nil
	backfilling := exists && cursorErr == nil
	collect := func() {
		if needsBaseline {
			// If this is an upgrade with an existing app audit history, start at
			// the first session event after its newest RDP login. This recovers
			// reconnects missed by older builds without importing pre-install
			// history. A clean first install still starts at the event-log tail.
			if lastLogin, err := audit.LatestRDPWindowsLogonTime(root); err == nil && !lastLogin.IsZero() {
				if first, found, err := audit.FirstRDPSessionRecordIDAfter(lastLogin); err == nil && found && first > 0 {
					cursor = first - 1
					if audit.SaveSessionCursor(root, cursor) == nil {
						needsBaseline = false
						return
					}
				}
			}
			latest, err := audit.LatestRDPSessionRecordID()
			if err != nil {
				return
			}
			if err := audit.SaveSessionCursor(root, latest); err != nil {
				return
			}
			cursor = latest
			needsBaseline = false
			return
		}
		next, more, err := collectRDPSessionBatch(root, store, cursor, backfilling)
		if err != nil {
			return
		}
		cursor = next
		backfilling = more
	}
	collect()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		collect()
	}
}

func collectRDPSessionBatch(root string, store storage.Store, cursor uint64, backfill bool) (uint64, bool, error) {
	events, nextCursor, more, err := audit.RDPSessionLogonsAfter(cursor, 512)
	if err != nil {
		return cursor, false, err
	}
	if len(events) == 0 {
		if nextCursor != cursor {
			if err := audit.SaveSessionCursor(root, nextCursor); err != nil {
				return cursor, false, err
			}
		}
		return nextCursor, more, nil
	}
	unlock, err := storage.LockEnrollment()
	if err != nil {
		return cursor, false, err
	}
	defer unlock()
	for _, event := range events {
		sid, err := resolveAuditAccountSID(event.Username)
		if err != nil {
			// Do not guess whether an unresolvable account has active 2FA.
			continue
		}
		withoutOTP := backfill
		if !withoutOTP {
			enrolled, err := hasActiveEnrollment(store, sid)
			if err != nil {
				continue
			}
			withoutOTP = !enrolled
		}
		if !withoutOTP {
			continue
		}
		if err := audit.Append(root, audit.Event{
			Time: event.Time, SID: sid, Username: event.Username, IP: event.IP,
			Source: "rdp", Method: "none", Outcome: "success", Action: "Windows logon",
		}); err != nil {
			return cursor, false, err
		}
	}
	if nextCursor != cursor {
		if err := audit.SaveSessionCursor(root, nextCursor); err != nil {
			return cursor, false, err
		}
	}
	return nextCursor, more, nil
}

func resolveAuditAccountSID(username string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", errors.New("missing RDP username")
	}
	sid, _, _, err := windows.LookupSID("", username)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}
