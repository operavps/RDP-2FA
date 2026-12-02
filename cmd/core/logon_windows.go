//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"rdp-2fa/internal/audit"
	"rdp-2fa/internal/rdpauth"
	"rdp-2fa/internal/storage"
)

const enrollmentPipe = `\\.\pipe\RDP2FA`

func handle(req request) (response, error) {
	if req.Operation == "verify_login" || req.Operation == "login_status" || req.Operation == "recover_login" || req.Operation == "recovery_questions_login" || req.Operation == "console_protection_active" || req.Operation == "rdp_protection_active" || req.Operation == "audit_login_result" {
		return loginOperation(req)
	}
	return callEnrollmentService(req)
}

func loginOperation(req request) (response, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return response{}, err
	}
	defer token.Close()
	identity, err := token.GetTokenUser()
	if err != nil || identity.User.Sid.String() != "S-1-5-18" {
		return response{}, errors.New("RDP OTP verification is restricted to the Windows sign-in process")
	}
	unlock, err := storage.LockEnrollment()
	if err != nil {
		return response{}, err
	}
	defer unlock()
	store, err := protectedStore()
	if err != nil {
		return response{}, err
	}
	if req.Operation == "console_protection_active" {
		sids, err := storage.ListRecordSIDs(enrollmentStorePath())
		if err != nil {
			return response{}, err
		}
		for _, sid := range sids {
			record, err := store.Load(sid)
			if err != nil {
				return response{}, err
			}
			if (record.Secret != "" && record.ConsoleEnabled) || record.RequireEnrollment {
				return response{ConsoleEnabled: true}, nil
			}
		}
		return response{}, nil
	}
	if req.Operation == "rdp_protection_active" {
		sids, err := storage.ListRecordSIDs(enrollmentStorePath())
		if err != nil {
			return response{}, err
		}
		for _, sid := range sids {
			record, err := store.Load(sid)
			if err != nil {
				return response{}, err
			}
			if record.Secret != "" || record.RequireEnrollment {
				return response{RDPProtectionActive: true}, nil
			}
		}
		return response{}, nil
	}
	sid, err := windows.StringToSid(req.SID)
	if err != nil || sid.String() != req.SID {
		return response{}, errors.New("invalid account SID")
	}
	switch req.Operation {
	case "login_status":
		required, err := rdpauth.RequiresOTP(store, req.SID, req.Console)
		record, recordErr := store.Load(req.SID)
		if errors.Is(recordErr, os.ErrNotExist) {
			recordErr = nil
		}
		return response{OTPRequired: required, EnrollmentRequired: recordErr == nil && record.RequireEnrollment && record.Secret == ""}, errors.Join(err, recordErr)
	case "verify_login":
		enrolled, err := rdpauth.VerifyForConsole(store, req.SID, req.Code, time.Now(), req.Console)
		outcome := "success"
		if err != nil {
			outcome = "failure"
		}
		if errors.Is(err, rdpauth.ErrRateLimited) {
			outcome = "blocked"
		}
		method := "otp"
		if !enrolled {
			method = "none"
		}
		_ = audit.Append(auditRoot(), audit.Event{SID: req.SID, Username: req.Username, IP: loginClientAddress(req), Source: signInSource(req.Console), Method: method, Outcome: outcome, Action: "Authenticator check"})
		result := response{Enrolled: enrolled}
		if enrolled && !req.Console && err != nil {
			if remaining, remainingErr := rdpauth.AttemptsRemaining(store, req.SID, false); remainingErr == nil {
				result.AttemptsRemaining = remaining
			}
		}
		return result, err
	case "recovery_questions_login":
		questions, err := rdpauth.RecoveryQuestions(store, req.SID)
		result := response{Questions: questions}
		if err == nil && len(questions) == 3 {
			result.Q1, result.Q2, result.Q3 = questions[0].Prompt, questions[1].Prompt, questions[2].Prompt
		}
		return result, err
	case "recover_login":
		err := rdpauth.Recover(store, req.SID, req.Answers, time.Now())
		outcome := "success"
		if err != nil {
			outcome = "failure"
		}
		if errors.Is(err, rdpauth.ErrRateLimited) {
			outcome = "blocked"
		}
		_ = audit.Append(auditRoot(), audit.Event{SID: req.SID, Username: req.Username, IP: loginClientAddress(req), Source: signInSource(req.Console), Method: "recovery", Outcome: outcome, Action: "Recovery check"})
		result := response{}
		if err != nil && !req.Console {
			if remaining, remainingErr := rdpauth.AttemptsRemaining(store, req.SID, true); remainingErr == nil {
				result.AttemptsRemaining = remaining
			}
		}
		return result, err
	case "audit_login_result":
		if req.Outcome != "success" && req.Outcome != "failure" {
			return response{}, errors.New("invalid audit outcome")
		}
		if req.Method != "otp" && req.Method != "recovery" && req.Method != "none" {
			return response{}, errors.New("invalid audit method")
		}
		_ = audit.Append(auditRoot(), audit.Event{SID: req.SID, Username: req.Username, IP: loginClientAddress(req), Source: signInSource(req.Console), Method: req.Method, Outcome: req.Outcome, Action: "Windows logon"})
		return response{}, nil
	default:
		return response{}, errors.New("unsupported sign-in operation")
	}
}

func loginClientAddress(req request) string {
	if req.Console {
		return "unavailable"
	}
	return audit.RDPSessionClientAddress(req.Username, req.SessionID, 24*time.Hour)
}

func signInSource(console bool) string {
	if console {
		return "console"
	}
	return "rdp"
}

func auditRoot() string {
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	return root
}

func enrollmentStorePath() string {
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	return filepath.Join(root, "RDP-2FA", "Data")
}

func protectedStore() (*storage.ProtectedFileStore, error) {
	store, err := storage.NewProtectedFileStore(enrollmentStorePath())
	if err != nil {
		return nil, err
	}
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	legacyPath := filepath.Join(root, "OperaVPS", "2FA")
	legacy, err := storage.NewProtectedFileStore(legacyPath)
	if err != nil {
		return nil, err
	}
	sids, err := storage.ListRecordSIDs(legacyPath)
	if err != nil {
		return nil, err
	}
	if err := storage.MigrateRecords(legacy, store, sids); err != nil {
		return nil, err
	}
	return store, nil
}

func callEnrollmentService(req request) (response, error) {
	var input bytes.Buffer
	if err := json.NewEncoder(&input).Encode(req); err != nil {
		return response{}, err
	}
	deadline := time.Now().Add(8 * time.Second)
	var pipe windows.Handle
	var err error
	for {
		name, nameErr := windows.UTF16PtrFromString(enrollmentPipe)
		if nameErr != nil {
			return response{}, nameErr
		}
		pipe, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
			windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return response{}, errors.New("the RDP-2FA service is unavailable")
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer windows.CloseHandle(pipe)

	data := input.Bytes()
	for len(data) > 0 {
		var written uint32
		if err := windows.WriteFile(pipe, data, &written, nil); err != nil {
			return response{}, err
		}
		if written == 0 {
			return response{}, io.ErrShortWrite
		}
		data = data[written:]
	}
	var output bytes.Buffer
	buf := make([]byte, 2048)
	for output.Len() < 16*1024 {
		var n uint32
		err := windows.ReadFile(pipe, buf, &n, nil)
		if err != nil {
			if err == windows.ERROR_BROKEN_PIPE {
				break
			}
			return response{}, err
		}
		if n == 0 {
			break
		}
		output.Write(buf[:n])
		if bytes.Contains(buf[:n], []byte{'\n'}) {
			break
		}
	}
	var result response
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		return response{}, errors.New("invalid response from the RDP-2FA service")
	}
	if !result.OK {
		if result.Error == "" {
			result.Error = "the RDP-2FA service rejected the request"
		}
		return result, errors.New(result.Error)
	}
	return result, nil
}
