//go:build windows

package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

//go:embed rdp_firewall.ps1
var rdpFirewallScript string

type rdpFirewallRule struct {
	Name            string   `json:"name"`
	Protocol        string   `json:"protocol"`
	LocalPorts      []string `json:"local_ports"`
	RemoteAddresses []string `json:"remote_addresses"`
}

type rdpFirewallResult struct {
	Port  int               `json:"port"`
	Rules []rdpFirewallRule `json:"rules"`
}

type rdpFirewallState struct {
	AllowedIPs []string            `json:"allowed_ips"`
	Original   map[string][]string `json:"original_remote_addresses"`
}

type rdpFirewallRequest struct {
	Operation string              `json:"operation"`
	Port      int                 `json:"port,omitempty"`
	IPs       []string            `json:"ips,omitempty"`
	Original  map[string][]string `json:"original_remote_addresses,omitempty"`
}

func rdpFirewallStatePath() string {
	return filepath.Join(programDataRoot(), "RDP-2FA", "Settings", "rdp-firewall.json")
}

func readRDPNetworkSettings() (int, []string, bool, error) {
	result, err := runRDPFirewall(rdpFirewallRequest{Operation: "status"})
	if err != nil {
		return 0, nil, false, err
	}
	state, err := loadRDPFirewallState()
	if err != nil {
		return 0, nil, false, err
	}
	ips := append([]string(nil), state.AllowedIPs...)
	if len(ips) == 0 {
		seen := make(map[string]bool)
		for _, rule := range result.Rules {
			for _, address := range rule.RemoteAddresses {
				if strings.EqualFold(address, "Any") || seen[address] {
					continue
				}
				seen[address] = true
				ips = append(ips, address)
			}
		}
		sort.Strings(ips)
	}
	return result.Port, ips, hasUsableRDPFirewallRule(result.Rules), nil
}

func applyRDPPort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("RDP port must be between 1 and 65535")
	}
	_, err := runRDPFirewall(rdpFirewallRequest{Operation: "set_port", Port: port})
	return err
}

func applyRDPAllowedIPs(input []string) ([]string, error) {
	ips, err := normalizeAllowedIPs(input)
	if err != nil {
		return nil, err
	}
	state, err := loadRDPFirewallState()
	if err != nil {
		return nil, err
	}
	if len(state.Original) == 0 {
		status, err := runRDPFirewall(rdpFirewallRequest{Operation: "status"})
		if err != nil {
			return nil, err
		}
		if !hasUsableRDPFirewallRule(status.Rules) {
			return nil, errors.New("no enabled inbound RDP firewall rules match the current listener port")
		}
		state.Original = make(map[string][]string, len(status.Rules))
		for _, rule := range status.Rules {
			state.Original[rule.Name] = append([]string(nil), rule.RemoteAddresses...)
		}
	}
	if len(ips) > 0 {
		for _, address := range ips {
			if !addressAllowedByOriginal(address, state.Original) {
				return nil, errors.New("the requested IP would broaden an existing RDP firewall restriction; no changes were made")
			}
		}
	}
	previous := append([]string(nil), state.AllowedIPs...)
	_, err = runRDPFirewall(rdpFirewallRequest{
		Operation: "set_ips", IPs: ips, Original: state.Original,
	})
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		if err := os.Remove(rdpFirewallStatePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			_, _ = runRDPFirewall(rdpFirewallRequest{Operation: "set_ips", IPs: previous, Original: state.Original})
			return nil, errors.New("RDP allowed IPs were reverted, but their saved settings could not be cleared")
		}
		return ips, nil
	}
	state.AllowedIPs = ips
	if err := saveRDPFirewallState(state); err != nil {
		_, _ = runRDPFirewall(rdpFirewallRequest{Operation: "set_ips", IPs: previous, Original: state.Original})
		return nil, errors.New("could not save the protected RDP allowed-IP settings")
	}
	return ips, nil
}

func hasUsableRDPFirewallRule(rules []rdpFirewallRule) bool {
	for _, rule := range rules {
		if strings.EqualFold(rule.Protocol, "TCP") {
			return true
		}
	}
	return false
}

func containsAny(values []string) bool {
	for _, value := range values {
		if strings.EqualFold(value, "Any") {
			return true
		}
	}
	return false
}

func runRDPFirewall(request rdpFirewallRequest) (rdpFirewallResult, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return rdpFirewallResult{}, err
	}
	units := utf16.Encode([]rune(rdpFirewallScript))
	scriptBytes := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(scriptBytes[i*2:], unit)
	}
	encodedScript := base64.StdEncoding.EncodeToString(scriptBytes)
	timeout := 20 * time.Second
	if request.Operation == "set_port" {
		// The port update also restarts TermService and may restore the prior
		// settings plus restart again if the first restart fails.
		timeout = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	powershell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if strings.HasPrefix(powershell, `\System32`) || os.Getenv("SystemRoot") == "" {
		powershell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	command := exec.CommandContext(ctx, powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedScript)
	command.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return rdpFirewallResult{}, errors.New("Windows Firewall operation timed out")
		}
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			return rdpFirewallResult{}, errors.New("Windows Firewall operation failed")
		}
		if len(message) > 500 {
			message = message[:500]
		}
		return rdpFirewallResult{}, fmt.Errorf("Windows Firewall operation failed: %s", message)
	}
	var result rdpFirewallResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		return rdpFirewallResult{}, errors.New("Windows Firewall returned an invalid status")
	}
	return result, nil
}

func loadRDPFirewallState() (rdpFirewallState, error) {
	data, err := os.ReadFile(rdpFirewallStatePath())
	if errors.Is(err, os.ErrNotExist) {
		return rdpFirewallState{}, nil
	}
	if err != nil {
		return rdpFirewallState{}, err
	}
	var state rdpFirewallState
	if err := json.Unmarshal(data, &state); err != nil {
		return rdpFirewallState{}, errors.New("saved RDP allowed-IP settings are invalid")
	}
	return state, nil
}

func saveRDPFirewallState(state rdpFirewallState) error {
	path := rdpFirewallStatePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "rdp-firewall-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(temporary)
		return err
	}
	if _, err := file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := windows.MoveFileEx(windows.StringToUTF16Ptr(temporary), windows.StringToUTF16Ptr(path), windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}
