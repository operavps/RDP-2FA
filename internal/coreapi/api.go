// Package coreapi contains the per-account enrollment workflow used by the
// privileged server service and the local development helper.
package coreapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"rdp-2fa/internal/appstate"
	"rdp-2fa/internal/audit"
	"rdp-2fa/internal/enrollment"
	"rdp-2fa/internal/storage"

	"github.com/skip2/go-qrcode"
)

type Request struct {
	Operation            string   `json:"operation"`
	Code                 string   `json:"code,omitempty"`
	SID                  string   `json:"sid,omitempty"`
	QuestionIDs          []string `json:"question_ids,omitempty"`
	Answers              []string `json:"answers,omitempty"`
	ConsoleEnabled       bool     `json:"console_enabled,omitempty"`
	Console              bool     `json:"console,omitempty"`
	OTPAttemptLimit      int      `json:"rdp_otp_attempt_limit,omitempty"`
	RecoveryAttemptLimit int      `json:"rdp_recovery_attempt_limit,omitempty"`
	RDPPort              int      `json:"rdp_port,omitempty"`
	AllowedIPs           []string `json:"allowed_ips,omitempty"`
	Username             string   `json:"username,omitempty"`
	SessionID            uint32   `json:"session_id,omitempty"`
	Source               string   `json:"source,omitempty"`
	Outcome              string   `json:"outcome,omitempty"`
	Method               string   `json:"method,omitempty"`
	TargetUsername       string   `json:"target_username,omitempty"`
	Password             string   `json:"password,omitempty"`
	CurrentPassword      string   `json:"current_password,omitempty"`
	NewPassword          string   `json:"new_password,omitempty"`
}

type Response struct {
	OK                       bool                          `json:"ok"`
	Error                    string                        `json:"error,omitempty"`
	Enrolled                 bool                          `json:"enrolled,omitempty"`
	OTPRequired              bool                          `json:"otp_required,omitempty"`
	AttemptsRemaining        int                           `json:"attempts_remaining,omitempty"`
	RDPProtectionActive      bool                          `json:"rdp_protection_active,omitempty"`
	RecoveryNeeded           bool                          `json:"recovery_needed,omitempty"`
	Migration                bool                          `json:"migration,omitempty"`
	QR                       string                        `json:"qr,omitempty"`
	Questions                []enrollment.RecoveryQuestion `json:"questions,omitempty"`
	ConfiguredQuestions      []enrollment.RecoveryQuestion `json:"configured_questions,omitempty"`
	ConsoleEnabled           bool                          `json:"console_enabled,omitempty"`
	Account                  string                        `json:"account,omitempty"`
	OTPAttemptLimit          int                           `json:"rdp_otp_attempt_limit,omitempty"`
	RecoveryAttemptLimit     int                           `json:"rdp_recovery_attempt_limit,omitempty"`
	RDPPort                  int                           `json:"rdp_port,omitempty"`
	AllowedIPs               []string                      `json:"allowed_ips,omitempty"`
	CurrentClientIP          string                        `json:"current_client_ip,omitempty"`
	CanManageRDPNetwork      bool                          `json:"can_manage_rdp_network,omitempty"`
	IsAdministrator          bool                          `json:"is_administrator,omitempty"`
	ForcePasswordChange      bool                          `json:"force_password_change,omitempty"`
	ForcePasswordChangeError string                        `json:"force_password_change_error,omitempty"`
	PasswordChanged          bool                          `json:"password_changed,omitempty"`
	EnrollmentRequired       bool                          `json:"enrollment_required,omitempty"`
	Users                    []ManagedUser                 `json:"users,omitempty"`
	RDPFirewallReady         bool                          `json:"rdp_firewall_ready,omitempty"`
	NetworkError             string                        `json:"network_error,omitempty"`
	ManualSecret             string                        `json:"manual_secret,omitempty"`
	Q1                       string                        `json:"q1,omitempty"`
	Q2                       string                        `json:"q2,omitempty"`
	Q3                       string                        `json:"q3,omitempty"`
	Logs                     []audit.Event                 `json:"logs,omitempty"`
}

type ManagedUser struct {
	Username             string `json:"username"`
	Enabled              bool   `json:"enabled"`
	Enrolled             bool   `json:"enrolled"`
	EnrollmentRequired   bool   `json:"enrollment_required,omitempty"`
	BuiltInAdministrator bool   `json:"built_in_administrator,omitempty"`
}

type Processor struct {
	mu        sync.Mutex
	store     storage.Store
	workflows map[string]*appstate.Workflow
}

func New(store storage.Store) *Processor {
	return &Processor{store: store, workflows: make(map[string]*appstate.Workflow)}
}

func (p *Processor) Handle(sid, account string, req Request) (Response, error) {
	if p == nil || p.store == nil || sid == "" || account == "" {
		return Response{}, errors.New("account workflow is unavailable")
	}
	p.mu.Lock()
	flow := p.workflows[sid]
	if flow == nil {
		var err error
		flow, err = appstate.New(p.store, sid, account)
		if err != nil {
			p.mu.Unlock()
			return Response{}, err
		}
		p.workflows[sid] = flow
	}
	p.mu.Unlock()

	switch req.Operation {
	case "status":
		enrolled, recoveryNeeded, err := flow.Status()
		if err != nil {
			return Response{}, err
		}
		security, err := flow.SecuritySettings()
		if err != nil {
			return Response{}, err
		}
		configuredQuestions, err := flow.ConfiguredRecoveryQuestions()
		if err != nil {
			return Response{}, err
		}
		enrollmentRequired, err := flow.EnrollmentRequired()
		if err != nil {
			return Response{}, err
		}
		result := Response{Enrolled: enrolled, RecoveryNeeded: recoveryNeeded, EnrollmentRequired: enrollmentRequired, Questions: enrollment.RecoveryQuestions(), ConfiguredQuestions: configuredQuestions, Account: account, ConsoleEnabled: security.ConsoleEnabled, OTPAttemptLimit: security.OTPAttemptLimit, RecoveryAttemptLimit: security.RecoveryAttemptLimit}
		return result, nil
	case "set_console":
		if err := flow.SetConsoleEnabled(req.ConsoleEnabled); err != nil {
			return Response{}, err
		}
		return Response{ConsoleEnabled: req.ConsoleEnabled}, nil
	case "set_limits":
		if err := flow.SetRDPAttemptLimits(req.OTPAttemptLimit, req.RecoveryAttemptLimit); err != nil {
			return Response{}, err
		}
		return Response{OTPAttemptLimit: req.OTPAttemptLimit, RecoveryAttemptLimit: req.RecoveryAttemptLimit}, nil
	case "set_security":
		if err := flow.SetSecuritySettings(req.ConsoleEnabled, req.OTPAttemptLimit, req.RecoveryAttemptLimit); err != nil {
			return Response{}, err
		}
		return Response{ConsoleEnabled: req.ConsoleEnabled, OTPAttemptLimit: req.OTPAttemptLimit, RecoveryAttemptLimit: req.RecoveryAttemptLimit}, nil
	case "require_enrollment":
		if err := flow.SetEnrollmentRequired(true); err != nil {
			return Response{}, err
		}
		return Response{EnrollmentRequired: true}, nil
	case "update_recovery":
		if err := flow.UpdateRecovery(req.QuestionIDs, req.Answers, time.Now()); err != nil {
			return Response{}, err
		}
		return Response{}, nil
	case "begin":
		uri, migration, err := flow.Begin()
		if err != nil {
			return Response{}, err
		}
		result := Response{Migration: migration, Questions: enrollment.RecoveryQuestions()}
		if uri != "" {
			result.ManualSecret = secretFromURI(uri)
			qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
			if err != nil {
				flow.Cancel()
				return Response{}, fmt.Errorf("create setup QR code: %w", err)
			}
			result.QR = "data:image/png;base64," + base64.StdEncoding.EncodeToString(qr)
		}
		return result, nil
	case "replace":
		uri, err := flow.BeginReplacement(req.Code, time.Now())
		if err != nil {
			return Response{}, err
		}
		qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
		if err != nil {
			flow.Cancel()
			return Response{}, err
		}
		return Response{QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(qr), ManualSecret: secretFromURI(uri), Questions: enrollment.RecoveryQuestions()}, nil
	case "verify":
		if err := flow.Verify(req.Code, req.QuestionIDs, req.Answers, time.Now()); err != nil {
			return Response{}, err
		}
		return Response{}, nil
	case "cancel":
		flow.Cancel()
		return Response{}, nil
	case "remove":
		if err := flow.Remove(); err != nil {
			return Response{}, err
		}
		flow.Cancel()
		return Response{}, nil
	default:
		return Response{}, errors.New("unknown core operation")
	}
}

func secretFromURI(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	return parsed.Query().Get("secret")
}
