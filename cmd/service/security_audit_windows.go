//go:build windows

package main

import (
	"errors"
	"os"
	"time"

	"rdp-2fa/internal/audit"
	"rdp-2fa/internal/storage"
)

func runSecurityAuditCollector(store storage.Store) {
	root := programDataRoot()
	cursor, exists, cursorErr := audit.LoadSecurityCursor(root)
	needsBaseline := !exists || cursorErr != nil
	backfilling := exists && cursorErr == nil
	collect := func() {
		if needsBaseline {
			latest, err := audit.LatestSecurityRecordID()
			if err != nil {
				return
			}
			if err := audit.SaveSecurityCursor(root, latest); err != nil {
				return
			}
			cursor = latest
			needsBaseline = false
			return
		}
		next, more, err := collectSecurityBatch(root, store, cursor, backfilling)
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

func collectSecurityBatch(root string, store storage.Store, cursor uint64, backfill bool) (uint64, bool, error) {
	events, nextCursor, more, err := audit.SecurityLogonsAfter(cursor, 512)
	if err != nil {
		return cursor, false, err
	}
	if len(events) == 0 {
		if nextCursor != cursor {
			if err := audit.SaveSecurityCursor(root, nextCursor); err != nil {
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
		withoutOTP := backfill
		if !withoutOTP {
			enrolled, err := hasActiveEnrollment(store, event.SID)
			if err != nil {
				// Do not infer password-only authentication from an unreadable
				// enrollment record. The checkpoint can still move past it.
				continue
			}
			withoutOTP = !enrolled
		}
		if !withoutOTP {
			continue
		}
		outcome := "failure"
		if event.EventID == 4624 {
			outcome = "success"
		}
		if err := audit.Append(root, audit.Event{
			Time: event.Time, SID: event.SID, Username: event.Username, IP: event.IP,
			Source: "rdp", Method: "none", Outcome: outcome, Action: "Windows logon",
		}); err != nil {
			return cursor, false, err
		}
	}
	if nextCursor != cursor {
		if err := audit.SaveSecurityCursor(root, nextCursor); err != nil {
			return cursor, false, err
		}
	}
	return nextCursor, more, nil
}

func hasActiveEnrollment(store storage.Store, sid string) (bool, error) {
	if sid == "" || sid == "S-1-0-0" {
		return false, nil
	}
	record, err := store.Load(sid)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return record.Secret != "", nil
}
