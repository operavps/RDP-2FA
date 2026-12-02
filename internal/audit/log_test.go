package audit

import (
	"testing"
	"time"
)

func TestAppendAndListAreAccountScopedAndNewestFirst(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	for _, e := range []Event{
		{Time: now.Add(-time.Minute), SID: "S-1", Username: "alice", Source: "rdp", Method: "otp", Outcome: "failure"},
		{Time: now, SID: "S-1", Username: "alice", Source: "management", Method: "none", Outcome: "success", Action: "2fa_enabled"},
		{Time: now, SID: "S-2", Username: "bob", Source: "rdp", Method: "otp", Outcome: "success"},
	} {
		if err := Append(root, e); err != nil {
			t.Fatal(err)
		}
	}
	events, err := List(root, "S-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != "2fa_enabled" || events[1].Outcome != "Failure" {
		t.Fatalf("events = %#v", events)
	}
	if events[0].SID != "" {
		t.Fatal("internal SID leaked to UI response")
	}
}

func TestPruneDropsExpiredEvents(t *testing.T) {
	root := t.TempDir()
	if err := Append(root, Event{Time: time.Now().Add(-Retention - time.Hour), SID: "S-1", Source: "rdp", Outcome: "failure"}); err != nil {
		t.Fatal(err)
	}
	if err := Append(root, Event{Time: time.Now(), SID: "S-1", Source: "rdp", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	events, err := List(root, "S-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Outcome != "Success" {
		t.Fatalf("events = %#v", events)
	}
}

func TestRepeatedBlockedEventsAreCoalescedWithCount(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if err := Append(root, Event{Time: now.Add(time.Duration(i) * time.Second), SID: "S-1", Username: "alice", IP: "192.0.2.1", Source: "rdp", Method: "otp", Outcome: "blocked", Action: "Authenticator check"}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := List(root, "S-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Count != 3 || events[0].Outcome != "Blocked" || events[0].Method != "OTP" {
		t.Fatalf("coalesced events = %#v", events)
	}
}

func TestWindowsLogonEventDeduplicatesAndPreservesAuthenticationMethod(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	if err := Append(root, Event{Time: now, SID: "S-1", Username: "alice", IP: "unavailable", Source: "rdp", Method: "recovery", Outcome: "success", Action: "Windows logon"}); err != nil {
		t.Fatal(err)
	}
	if err := Append(root, Event{Time: now.Add(time.Second), SID: "S-1", Username: "alice", IP: "198.51.100.10", Source: "rdp", Method: "none", Outcome: "success", Action: "Windows logon"}); err != nil {
		t.Fatal(err)
	}
	events, err := List(root, "S-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Method != "Recovery" || events[0].IP != "198.51.100.10" {
		t.Fatalf("reconciled events = %#v", events)
	}
}

func TestWindowsLogonEventReplacesGenericMethodWithSpecificMethod(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	if err := Append(root, Event{Time: now, SID: "S-1", Username: "alice", IP: "198.51.100.10", Source: "rdp", Method: "none", Outcome: "failure", Action: "Windows logon"}); err != nil {
		t.Fatal(err)
	}
	if err := Append(root, Event{Time: now.Add(time.Second), SID: "S-1", Username: "alice", IP: "unavailable", Source: "rdp", Method: "otp", Outcome: "failure", Action: "Windows logon"}); err != nil {
		t.Fatal(err)
	}
	events, err := List(root, "S-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Method != "OTP" || events[0].IP != "198.51.100.10" {
		t.Fatalf("reconciled events = %#v", events)
	}
}

func TestLatestRDPWindowsLogonTimeIgnoresActivityAndOtherSources(t *testing.T) {
	root := t.TempDir()
	first := time.Date(2026, 10, 28, 17, 0, 0, 0, time.UTC)
	latest := first.Add(time.Minute)
	for _, event := range []Event{
		{Time: first, SID: "S-1", Source: "rdp", Action: "Windows logon", Outcome: "success"},
		{Time: latest, SID: "S-1", Source: "management", Action: "2FA disabled", Outcome: "success"},
		{Time: latest.Add(time.Minute), SID: "S-1", Source: "console", Action: "Windows logon", Outcome: "success"},
	} {
		if err := Append(root, event); err != nil {
			t.Fatal(err)
		}
	}
	got, err := LatestRDPWindowsLogonTime(root)
	if err != nil || !got.Equal(first) {
		t.Fatalf("latest RDP Windows logon = %v, err=%v; want %v", got, err, first)
	}
}
