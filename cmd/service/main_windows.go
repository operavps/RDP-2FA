//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"

	"rdp-2fa/internal/audit"
	"rdp-2fa/internal/coreapi"
	"rdp-2fa/internal/storage"
)

const pipeName = `\\.\pipe\RDP2FA`
const serviceName = "2FA-RDP-Service"
const maxPipeInstances = 16

var impersonatePipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
var wtsQuerySessionInformation = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
var wtsFreeMemory = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSFreeMemory")
var managementAddressCache sync.Map
var netUserSetInfo = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserSetInfo")
var netUserChangePassword = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserChangePassword")

const (
	wtsUserName      = 5
	wtsDomainName    = 7
	wtsSessionLogon  = 5
	wtsSessionLogoff = 6
	wtsRemoteConnect = 3
)

type wtsSessionNotification struct {
	Size      uint32
	SessionID uint32
}

type sessionAddress struct {
	Username string
	Address  string
}

type serviceHandler struct{}

func main() {
	if len(os.Args) > 1 && strings.EqualFold(os.Args[1], "--console") {
		if err := runPipeServer(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	interactive, err := svc.IsAnInteractiveSession()
	if err != nil {
		os.Exit(1)
	}
	if interactive {
		err = debug.Run(serviceName, serviceHandler{})
	} else {
		err = svc.Run(serviceName, serviceHandler{})
	}
	if err != nil {
		os.Exit(1)
	}
}

func (serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	serverExited := make(chan error, 1)
	go func() { serverExited <- runPipeServer() }()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	for {
		select {
		case change, ok := <-requests:
			if !ok {
				return false, 0
			}
			switch change.Cmd {
			case svc.Interrogate:
				changes <- change.CurrentStatus
			case svc.SessionChange:
				if change.EventData != 0 {
					notification := (*wtsSessionNotification)(unsafe.Pointer(change.EventData))
					switch change.EventType {
					case wtsSessionLogon, wtsRemoteConnect:
						if username := sessionUserName(notification.SessionID); username != "" {
							address := audit.RDPSessionClientAddress(username, notification.SessionID, 30*24*time.Hour)
							if address != "unavailable" {
								managementAddressCache.Store(notification.SessionID, sessionAddress{Username: username, Address: address})
							}
						}
					case wtsSessionLogoff:
						managementAddressCache.Delete(notification.SessionID)
					}
				}
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				return false, 0
			}
		case err := <-serverExited:
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

func runPipeServer() error {
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	newPath := filepath.Join(root, "RDP-2FA", "Data")
	store, err := storage.NewProtectedFileStore(newPath)
	if err != nil {
		return err
	}
	if err := migrateLegacyData(root, store); err != nil {
		return err
	}
	processor := coreapi.New(store)
	go runSecurityAuditCollector(store)
	go runRDPSessionAuditCollector(store)
	name, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	firstPipeInstance := true
	for {
		flags := uint32(windows.PIPE_ACCESS_DUPLEX)
		if firstPipeInstance {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		handle, createErr := windows.CreateNamedPipe(
			name,
			flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			maxPipeInstances, 16*1024, 16*1024, 0, sa)
		if createErr != nil {
			if createErr == windows.ERROR_PIPE_BUSY {
				waitNamedPipe.Call(uintptr(unsafe.Pointer(name)), 1000)
				continue
			}
			return createErr
		}
		firstPipeInstance = false
		connectErr := windows.ConnectNamedPipe(handle, nil)
		if connectErr != nil && connectErr != windows.ERROR_PIPE_CONNECTED {
			windows.CloseHandle(handle)
			continue
		}
		go func(pipe windows.Handle) {
			serveRequest(pipe, processor, store)
			_ = windows.DisconnectNamedPipe(pipe)
			_ = windows.CloseHandle(pipe)
		}(handle)
	}
}

func migrateLegacyData(root string, destination storage.Store) error {
	oldPath := filepath.Join(root, "OperaVPS", "2FA")
	oldStore, err := storage.NewProtectedFileStore(oldPath)
	if err != nil {
		return err
	}
	sids, err := storage.ListRecordSIDs(oldPath)
	if err != nil {
		return err
	}
	unlock, err := storage.LockEnrollment()
	if err != nil {
		return err
	}
	defer unlock()
	return storage.MigrateRecords(oldStore, destination, sids)
}

func serveRequest(pipe windows.Handle, processor *coreapi.Processor, store *storage.ProtectedFileStore) {
	requestData, err := readRequest(pipe)
	if err != nil {
		writeResponse(pipe, coreapi.Response{Error: "Invalid service request."})
		return
	}
	sid, account, sessionID, err := callerIdentity(pipe)
	if err != nil {
		writeResponse(pipe, coreapi.Response{Error: "Cannot identify the Windows account."})
		return
	}
	admin := callerIsAdministrator(pipe)
	forceChange := false
	var forceChangeErr error
	if admin {
		forceChange, forceChangeErr = readForcePasswordChange()
	}
	if admin && requestData.Operation != "status" && requestData.Operation != "change_password" && (forceChange || forceChangeErr != nil) {
		message := "Change the administrator password before using other RDP-2FA features."
		if forceChangeErr != nil {
			message = "The administrator password-change requirement could not be read. Correct RDP-2FA.exe.config before continuing."
		}
		if action := managementAction(requestData.Operation); action != "" {
			_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: "failure", Action: action})
		}
		writeResponse(pipe, coreapi.Response{Error: message, ForcePasswordChange: true, ForcePasswordChangeError: errorText(forceChangeErr)})
		return
	}
	if requestData.Operation == "set_rdp_port" || requestData.Operation == "set_rdp_allowed_ips" {
		var result coreapi.Response
		if !admin {
			err = errors.New("administrator rights are required to change the RDP port or firewall allow list")
		} else if requestData.Operation == "set_rdp_port" {
			err = applyRDPPort(requestData.RDPPort)
			if err == nil {
				result.RDPPort = requestData.RDPPort
			}
		} else {
			result.AllowedIPs, err = applyRDPAllowedIPs(requestData.AllowedIPs)
		}
		outcome := "success"
		if err != nil {
			outcome = "failure"
			result.Error = err.Error()
		} else {
			result.OK = true
		}
		_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: outcome, Action: managementAction(requestData.Operation)})
		writeResponse(pipe, result)
		return
	}
	if requestData.Operation == "rdp_network_status" {
		if !admin {
			writeResponse(pipe, coreapi.Response{Error: "administrator rights are required to view RDP port and firewall settings"})
			return
		}
		var result coreapi.Response
		result.RDPPort, result.AllowedIPs, result.RDPFirewallReady, err = readRDPNetworkSettings()
		result.CurrentClientIP = sessionClientAddress(sessionID, account)
		result.CanManageRDPNetwork = true
		if err != nil {
			result.NetworkError = err.Error()
		} else {
			result.OK = true
		}
		writeResponse(pipe, result)
		return
	}
	if requestData.Operation == "change_password" {
		err = changeOwnPassword(account, requestData.CurrentPassword, requestData.NewPassword)
		passwordChanged := err == nil
		forceStillActive := false
		if passwordChanged && admin {
			var currentForce bool
			currentForce, err = readForcePasswordChange()
			if err == nil && currentForce {
				err = clearForcePasswordChange()
				if err != nil {
					forceStillActive = true
				}
			}
			if err != nil {
				forceStillActive = true
			}
		}
		requestData.CurrentPassword, requestData.NewPassword = "", ""
		requestData.Password = ""
		outcome := "success"
		if err != nil {
			outcome = "failure"
		}
		action := "Self-service password change"
		if passwordChanged && forceStillActive {
			action += " (force-change setting update failed)"
		}
		_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: outcome, Action: action})
		result := coreapi.Response{OK: err == nil, PasswordChanged: passwordChanged, ForcePasswordChange: forceStillActive}
		if err != nil {
			if passwordChanged {
				result.Error = "Your Windows password changed, but RDP-2FA could not clear the force-change setting. The app remains restricted; check RDP-2FA.exe.config and relaunch."
			} else {
				result.Error = "Password change failed. Check the current password and Windows password policy."
			}
		}
		writeResponse(pipe, result)
		return
	}
	if requestData.Operation == "list_users" || requestData.Operation == "reset_user_password" || requestData.Operation == "require_user_2fa" || requestData.Operation == "disable_user_2fa" {
		if !admin {
			if requestData.Operation != "list_users" {
				_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: "failure", Action: managementAction(requestData.Operation)})
			}
			writeResponse(pipe, coreapi.Response{Error: "administrator rights are required to manage local users"})
			return
		}
		unlock, lockErr := storage.LockEnrollment()
		if lockErr != nil {
			writeResponse(pipe, coreapi.Response{Error: "Enrollment storage is unavailable."})
			return
		}
		var result coreapi.Response
		targetAudit := ""
		if requestData.Operation == "list_users" {
			result.Users, err = listManagedUsers(store)
		} else {
			var target string
			var targetSID string
			target, targetSID, err = resolveLocalUser(requestData.TargetUsername)
			if err == nil {
				targetAudit = target
				switch requestData.Operation {
				case "reset_user_password":
					err = resetLocalPassword(target, requestData.NewPassword)
					requestData.NewPassword = ""
				case "require_user_2fa":
					_, err = processor.Handle(targetSID, target, coreapi.Request{Operation: "require_enrollment"})
				case "disable_user_2fa":
					_, err = processor.Handle(targetSID, target, coreapi.Request{Operation: "remove"})
				}
			}
		}
		unlock()
		outcome := "success"
		if err != nil {
			outcome = "failure"
		}
		action := managementAction(requestData.Operation)
		if targetAudit != "" {
			action += " — " + targetAudit
		}
		if requestData.Operation != "list_users" {
			_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: outcome, Action: action})
		}
		if err != nil {
			result.Error = err.Error()
		} else {
			result.OK = true
		}
		writeResponse(pipe, result)
		return
	}
	// Firewall inventory uses PowerShell/NetSecurity and can take several
	// seconds on some Windows installations. Keep it out of the normal account
	// status path so launching the management app stays responsive.
	unlock, err := storage.LockEnrollment()
	if err != nil {
		writeResponse(pipe, coreapi.Response{Error: "Enrollment storage is unavailable."})
		return
	}
	if requestData.Operation == "logs" {
		filterSID := sid
		if callerIsAdministrator(pipe) {
			filterSID = ""
		}
		events, listErr := audit.List(programDataRoot(), filterSID, 1000)
		unlock()
		if listErr != nil {
			writeResponse(pipe, coreapi.Response{Error: "Audit log is unavailable."})
			return
		}
		writeResponse(pipe, coreapi.Response{OK: true, Logs: events})
		return
	}
	result, err := processor.Handle(sid, account, requestData)
	if requestData.Operation == "status" {
		result.IsAdministrator = admin
		if admin {
			result.ForcePasswordChange = forceChange || forceChangeErr != nil
			result.ForcePasswordChangeError = errorText(forceChangeErr)
		}
	}
	if action := managementAction(requestData.Operation); action != "" {
		outcome := "success"
		if err != nil {
			outcome = "failure"
		}
		_ = audit.Append(programDataRoot(), audit.Event{SID: sid, Username: account, IP: sessionClientAddress(sessionID, account), Source: "management", Method: "none", Outcome: outcome, Action: action})
	}
	unlock()
	if err != nil {
		result.OK = false
		result.Error = err.Error()
		writeResponse(pipe, result)
		return
	}
	result.OK = true
	writeResponse(pipe, result)
}

func callerIsAdministrator(pipe windows.Handle) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	result, _, _ := impersonatePipeClient.Call(uintptr(pipe))
	if result == 0 {
		return false
	}
	defer windows.RevertToSelf()
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return false
	}
	var token windows.Token
	if err = windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &token); err != nil {
		return false
	}
	defer token.Close()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	member, err := token.IsMember(admins)
	if err == nil && member {
		return true
	}
	linked, err := token.GetLinkedToken()
	if err != nil {
		return false
	}
	defer linked.Close()
	member, err = linked.IsMember(admins)
	return err == nil && member
}

type userInfo1 struct {
	Name, Password    *uint16
	PasswordAge, Priv uint32
	HomeDir, Comment  *uint16
	Flags             uint32
	ScriptPath        *uint16
}
type userInfo1003 struct{ Password *uint16 }

func listManagedUsers(store storage.Store) ([]coreapi.ManagedUser, error) {
	var result []coreapi.ManagedUser
	var resume uint32
	for {
		var buffer *byte
		var read, total uint32
		err := windows.NetUserEnum(nil, 1, 2, &buffer, ^uint32(0), &read, &total, &resume)
		if err != nil && err != syscall.Errno(234) {
			return nil, err
		}
		if buffer != nil {
			entries := unsafe.Slice((*userInfo1)(unsafe.Pointer(buffer)), read)
			for _, entry := range entries {
				if entry.Name == nil {
					continue
				}
				username := windows.UTF16PtrToString(entry.Name)
				if entry.Flags&2 != 0 {
					continue
				}
				sidText := localAccountSID(username)
				user := coreapi.ManagedUser{Username: username, Enabled: true, BuiltInAdministrator: strings.HasSuffix(sidText, "-500")}
				if sidText == "" {
					_ = windows.NetApiBufferFree(buffer)
					return nil, fmt.Errorf("could not resolve SID for local user %s", username)
				}
				if record, loadErr := store.Load(sidText); loadErr == nil {
					user.Enrolled = record.Secret != ""
					user.EnrollmentRequired = record.RequireEnrollment && !user.Enrolled
				} else if !errors.Is(loadErr, os.ErrNotExist) {
					_ = windows.NetApiBufferFree(buffer)
					return nil, fmt.Errorf("could not read protected 2FA state for local user %s", username)
				}
				result = append(result, user)
			}
			_ = windows.NetApiBufferFree(buffer)
		}
		if err == nil {
			break
		}
	}
	sort.Slice(result, func(i, j int) bool { return strings.ToLower(result[i].Username) < strings.ToLower(result[j].Username) })
	return result, nil
}

func resolveLocalUser(input string) (string, string, error) {
	input = strings.TrimSpace(input)
	if input == "" || strings.ContainsAny(input, `\\/@`) {
		return "", "", errors.New("select a valid local Windows user")
	}
	users, err := listLocalNames()
	if err != nil {
		return "", "", err
	}
	for _, name := range users {
		if strings.EqualFold(name, input) {
			sid := localAccountSID(name)
			if sid == "" {
				return "", "", errors.New("could not resolve the local account SID")
			}
			return name, sid, nil
		}
	}
	return "", "", errors.New("the selected account is not a local Windows user")
}

func listLocalNames() ([]string, error) {
	var names []string
	var resume uint32
	for {
		var buffer *byte
		var read, total uint32
		err := windows.NetUserEnum(nil, 1, 2, &buffer, ^uint32(0), &read, &total, &resume)
		if err != nil && err != syscall.Errno(234) {
			return nil, err
		}
		if buffer != nil {
			for _, entry := range unsafe.Slice((*userInfo1)(unsafe.Pointer(buffer)), read) {
				if entry.Name != nil {
					names = append(names, windows.UTF16PtrToString(entry.Name))
				}
			}
			_ = windows.NetApiBufferFree(buffer)
		}
		if err == nil {
			break
		}
	}
	return names, nil
}

func localAccountSID(username string) string {
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	qualified, err := windows.UTF16PtrFromString(host + `\` + username)
	if err != nil {
		return ""
	}
	var sidSize, domainSize, use uint32
	_ = windows.LookupAccountName(nil, qualified, nil, &sidSize, nil, &domainSize, &use)
	if sidSize == 0 || sidSize > 1024 {
		return ""
	}
	sidBytes := make([]byte, sidSize)
	domain := make([]uint16, domainSize+2)
	if windows.LookupAccountName(nil, qualified, (*windows.SID)(unsafe.Pointer(&sidBytes[0])), &sidSize, &domain[0], &domainSize, &use) != nil {
		return ""
	}
	if !strings.EqualFold(windows.UTF16ToString(domain), host) {
		return ""
	}
	return (*windows.SID)(unsafe.Pointer(&sidBytes[0])).String()
}

func changeOwnPassword(account, current, next string) error {
	domain := ""
	username := account
	if slash := strings.LastIndex(account, `\`); slash >= 0 {
		domain, username = account[:slash], account[slash+1:]
	}
	name, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return err
	}
	var domainPtr *uint16
	if domain != "" {
		domainPtr, err = windows.UTF16PtrFromString(domain)
		if err != nil {
			return err
		}
	}
	oldp, err := windows.UTF16PtrFromString(current)
	if err != nil {
		return err
	}
	newp, err := windows.UTF16PtrFromString(next)
	if err != nil {
		return err
	}
	defer wipeUTF16(oldp)
	defer wipeUTF16(newp)
	r, _, _ := netUserChangePassword.Call(uintptr(unsafe.Pointer(domainPtr)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(oldp)), uintptr(unsafe.Pointer(newp)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func resetLocalPassword(username, password string) error {
	if len(password) < 1 {
		return errors.New("new password is required")
	}
	name, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return err
	}
	wide, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return err
	}
	defer wipeUTF16(wide)
	info := userInfo1003{Password: wide}
	var parm uint32
	r, _, _ := netUserSetInfo.Call(0, uintptr(unsafe.Pointer(name)), 1003, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func wipeUTF16(value *uint16) {
	if value == nil {
		return
	}
	for p := value; *p != 0; p = (*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + unsafe.Sizeof(*p))) {
		*p = 0
	}
}

func programDataRoot() string {
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	return root
}

func managementAction(operation string) string {
	switch operation {
	case "begin":
		return "2FA setup started"
	case "verify":
		return "2FA enabled"
	case "replace":
		return "Authenticator replacement started"
	case "remove":
		return "2FA disabled"
	case "update_recovery":
		return "Recovery configured"
	case "set_console":
		return "Console protection changed"
	case "set_limits":
		return "RDP attempt limits changed"
	case "set_security":
		return "Security settings changed"
	case "set_rdp_port":
		return "RDP listener port changed"
	case "set_rdp_allowed_ips":
		return "RDP firewall allow list changed"
	case "cancel":
		return "2FA setup cancelled"
	case "change_password":
		return "Self-service password change"
	case "reset_user_password":
		return "Local user password reset"
	case "require_user_2fa":
		return "2FA enrollment required for local user"
	case "disable_user_2fa":
		return "Local user 2FA disabled"
	default:
		return ""
	}
}

func callerIdentity(pipe windows.Handle) (string, string, uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	result, _, callErr := impersonatePipeClient.Call(uintptr(pipe))
	if result == 0 {
		return "", "", 0, callErr
	}
	defer windows.RevertToSelf()
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return "", "", 0, err
	}
	var token windows.Token
	if err = windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &token); err != nil {
		return "", "", 0, err
	}
	defer token.Close()
	identity, err := token.GetTokenUser()
	if err != nil {
		return "", "", 0, err
	}
	var sessionID uint32
	var returned uint32
	if err = windows.GetTokenInformation(token, uint32(windows.TokenSessionId), (*byte)(unsafe.Pointer(&sessionID)), uint32(unsafe.Sizeof(sessionID)), &returned); err != nil {
		return "", "", 0, err
	}
	sid := identity.User.Sid.String()
	name, domain, _, lookupErr := identity.User.Sid.LookupAccount("")
	if lookupErr == nil && domain != "" {
		name = domain + `\` + name
	}
	if name == "" {
		name = sid
	}
	return sid, name, sessionID, nil
}

func sessionClientAddress(sessionID uint32, username string) string {
	if cached, ok := managementAddressCache.Load(sessionID); ok {
		entry := cached.(sessionAddress)
		if strings.EqualFold(entry.Username, username) {
			return entry.Address
		}
	}
	address := audit.RDPSessionClientAddress(username, sessionID, 30*24*time.Hour)
	if address != "unavailable" {
		managementAddressCache.Store(sessionID, sessionAddress{Username: username, Address: address})
	}
	return address
}

func sessionUserName(sessionID uint32) string {
	query := func(infoClass uintptr) string {
		var data uintptr
		var bytes uint32
		result, _, _ := wtsQuerySessionInformation.Call(0, uintptr(sessionID), infoClass, uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&bytes)))
		if result == 0 || data == 0 {
			return ""
		}
		defer wtsFreeMemory.Call(data)
		if bytes < 2 {
			return ""
		}
		return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(data)))
	}
	username := query(wtsUserName)
	if username == "" {
		return ""
	}
	domain := query(wtsDomainName)
	if domain == "" {
		return username
	}
	return domain + `\` + username
}

func readRequest(pipe windows.Handle) (coreapi.Request, error) {
	var raw strings.Builder
	buf := make([]byte, 1024)
	for raw.Len() <= 16*1024 {
		var read uint32
		err := windows.ReadFile(pipe, buf, &read, nil)
		if err != nil {
			return coreapi.Request{}, err
		}
		if read == 0 {
			break
		}
		chunk := string(buf[:read])
		if newline := strings.IndexByte(chunk, '\n'); newline >= 0 {
			raw.WriteString(chunk[:newline])
			break
		}
		raw.WriteString(chunk)
	}
	if raw.Len() == 0 || raw.Len() > 16*1024 {
		return coreapi.Request{}, errors.New("invalid request length")
	}
	var req coreapi.Request
	decoder := json.NewDecoder(strings.NewReader(raw.String()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return coreapi.Request{}, err
	}
	if req.SID != "" || req.Operation == "verify_login" || req.Operation == "login_status" || req.Operation == "recover_login" || req.Operation == "recovery_questions_login" || req.Operation == "console_protection_active" || req.Operation == "rdp_protection_active" || req.Operation == "audit_login_result" {
		return coreapi.Request{}, errors.New("operation is not available through the enrollment service")
	}
	return req, nil
}

func writeResponse(pipe windows.Handle, result coreapi.Response) {
	var body strings.Builder
	if err := json.NewEncoder(&body).Encode(result); err != nil {
		return
	}
	data := []byte(body.String())
	for len(data) > 0 {
		var written uint32
		if err := windows.WriteFile(pipe, data, &written, nil); err != nil || written == 0 {
			return
		}
		data = data[written:]
	}
	_ = windows.FlushFileBuffers(pipe)
}
