package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const Retention = 90 * 24 * time.Hour
const maxEvents = 10000

type Event struct {
	Time     time.Time `json:"time"`
	SID      string    `json:"sid,omitempty"`
	Username string    `json:"username"`
	IP       string    `json:"ip"`
	Source   string    `json:"source"`
	Method   string    `json:"method"`
	Outcome  string    `json:"outcome"`
	Action   string    `json:"action,omitempty"`
	Count    int       `json:"count,omitempty"`
}

var mu sync.Mutex

func path(root string) string { return filepath.Join(root, "RDP-2FA", "Logs", "audit.jsonl") }

func Append(root string, event Event) error {
	mu.Lock()
	defer mu.Unlock()
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	if event.Username == "" {
		event.Username = "unavailable"
	}
	if event.IP == "" {
		event.IP = "unavailable"
	}
	switch strings.ToLower(event.Source) {
	case "rdp":
		event.Source = "RDP"
	case "console":
		event.Source = "Console"
	case "management":
		event.Source = "Management"
	default:
		return errors.New("invalid audit source")
	}
	switch strings.ToLower(event.Method) {
	case "", "none", "without otp":
		event.Method = "Without OTP"
	case "otp":
		event.Method = "OTP"
	case "recovery":
		event.Method = "Recovery"
	default:
		return errors.New("invalid audit method")
	}
	switch strings.ToLower(event.Outcome) {
	case "success":
		event.Outcome = "Success"
	case "failure":
		event.Outcome = "Failure"
	case "blocked":
		event.Outcome = "Blocked"
	default:
		return errors.New("invalid audit outcome")
	}
	if event.Count < 1 {
		event.Count = 1
	}
	dir := filepath.Dir(path(root))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := secureDirectory(dir); err != nil {
		return err
	}
	file := path(root)
	if err := prune(file, event.Time.Add(-Retention)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if event.Outcome == "Blocked" {
		merged, err := coalesceBlocked(file, event)
		if err != nil {
			return err
		}
		if merged {
			return nil
		}
	}
	if event.Source == "RDP" && event.Action == "Windows logon" {
		merged, err := reconcileWindowsLogon(file, event)
		if err != nil {
			return err
		}
		if merged {
			return nil
		}
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encErr := json.NewEncoder(f).Encode(event)
	if encErr == nil {
		encErr = f.Sync()
	}
	closeErr := f.Close()
	if encErr != nil {
		return encErr
	}
	return closeErr
}

// reconcileWindowsLogon merges the credential-provider result and Windows
// Security event for the same RDP attempt, preferring a specific OTP/recovery
// method and the Security event's source IP without emitting duplicate rows.
func reconcileWindowsLogon(file string, next Event) (bool, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == "" {
			continue
		}
		var previous Event
		if json.Unmarshal([]byte(lines[i]), &previous) != nil || previous.Source != "RDP" || previous.Action != "Windows logon" ||
			!strings.EqualFold(previous.Username, next.Username) || previous.Outcome != next.Outcome ||
			(previous.SID != "" && next.SID != "" && previous.SID != next.SID) || absDuration(previous.Time.Sub(next.Time)) > 2*time.Minute {
			continue
		}
		if next.Method != "Without OTP" || previous.Method == "Without OTP" {
			previous.Method = next.Method
		}
		if next.IP != "" && next.IP != "unavailable" {
			previous.IP = next.IP
		}
		if next.SID != "" {
			previous.SID = next.SID
		}
		if next.Time.After(previous.Time) {
			previous.Time = next.Time
		}
		encoded, err := json.Marshal(previous)
		if err != nil {
			return false, err
		}
		lines[i] = string(encoded)
		return true, rewriteLines(filepath.Dir(file), file, lines)
	}
	return false, nil
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func coalesceBlocked(file string, next Event) (bool, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(data), "\n")
	var previous Event
	previousIndex := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if len(lines[i]) == 0 {
			continue
		}
		if json.Unmarshal([]byte(lines[i]), &previous) == nil {
			previousIndex = i
			break
		}
	}
	if previousIndex < 0 || previous.Outcome != "Blocked" || previous.Time.Before(next.Time.Add(-10*time.Minute)) ||
		previous.SID != next.SID || previous.Username != next.Username || previous.IP != next.IP ||
		previous.Source != next.Source || previous.Method != next.Method || previous.Action != next.Action {
		return false, nil
	}
	if previous.Count < 1 {
		previous.Count = 1
	}
	previous.Count++
	previous.Time = next.Time
	encoded, err := json.Marshal(previous)
	if err != nil {
		return false, err
	}
	lines[previousIndex] = string(encoded)
	return true, rewriteLines(filepath.Dir(file), file, lines)
}

func rewriteLines(dir, file string, lines []string) error {
	tmp, err := os.CreateTemp(dir, "audit-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0600)
	for _, line := range lines {
		if line == "" {
			continue
		}
		if _, err = tmp.WriteString(line + "\n"); err != nil {
			break
		}
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return err
	}
	if err = replaceFile(name, file); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func List(root, sid string, limit int) ([]Event, error) {
	mu.Lock()
	defer mu.Unlock()
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	file := path(root)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return nil, err
	}
	if err := secureDirectory(filepath.Dir(file)); err != nil {
		return nil, err
	}
	if err := prune(file, time.Now().UTC().Add(-Retention)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return []Event{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events := make([]Event, 0, 64)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		var event Event
		if json.Unmarshal(scanner.Bytes(), &event) != nil {
			continue
		}
		if sid == "" || event.SID == sid {
			events = append(events, event)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.After(events[j].Time) })
	if len(events) > limit {
		events = events[:limit]
	}
	for i := range events {
		events[i].SID = ""
	}
	return events, nil
}

// LatestRDPWindowsLogonTime returns the newest app-recorded RDP logon result.
// It is used to seed an additional Windows event-channel cursor during an
// upgrade, allowing session reconnects that happened after the last app event
// to be collected without importing older pre-install activity.
func LatestRDPWindowsLogonTime(root string) (time.Time, error) {
	mu.Lock()
	defer mu.Unlock()
	f, err := os.Open(path(root))
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()
	var latest time.Time
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		var event Event
		if json.Unmarshal(scanner.Bytes(), &event) != nil || !strings.EqualFold(event.Source, "RDP") || !strings.EqualFold(event.Action, "Windows logon") {
			continue
		}
		if event.Time.After(latest) {
			latest = event.Time
		}
	}
	if err := scanner.Err(); err != nil {
		return time.Time{}, err
	}
	return latest, nil
}

func prune(file string, cutoff time.Time) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	kept := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		var event Event
		if json.Unmarshal([]byte(line), &event) != nil || event.Time.Before(cutoff) {
			continue
		}
		kept = append(kept, []byte(line))
	}
	if len(kept) > maxEvents {
		kept = kept[len(kept)-maxEvents:]
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "audit-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0600)
	for _, line := range kept {
		if _, err = tmp.Write(append(line, '\n')); err != nil {
			break
		}
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return err
	}
	return replaceFile(name, file)
}
