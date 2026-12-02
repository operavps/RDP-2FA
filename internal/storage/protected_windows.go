//go:build windows

package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func ListRecordSIDs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sids := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".dpapi") {
			continue
		}
		sids = append(sids, strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
	}
	return sids, nil
}

// ProtectedFileStore encrypts each SID-keyed record with machine-scoped DPAPI.
// Production installation must ACL the directory to SYSTEM and Administrators.
type ProtectedFileStore struct{ dir string }

func NewProtectedFileStore(dir string) (*ProtectedFileStore, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("storage path must be absolute")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return nil, fmt.Errorf("create protected storage ACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("read protected storage ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return nil, fmt.Errorf("apply protected storage ACL: %w", err)
	}
	return &ProtectedFileStore{dir: dir}, nil
}
func (s *ProtectedFileStore) path(sid string) (string, error) {
	if !strings.HasPrefix(sid, "S-") || strings.ContainsAny(sid, `/\\`) {
		return "", errors.New("invalid Windows SID")
	}
	return filepath.Join(s.dir, sid+".dpapi"), nil
}
func (s *ProtectedFileStore) Load(sid string) (Record, error) {
	p, err := s.path(sid)
	if err != nil {
		return Record{}, err
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		return Record{}, err
	}
	if len(blob) == 0 {
		return Record{}, errors.New("stored enrollment is empty")
	}
	var in, out windows.DataBlob
	in = windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	if err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return Record{}, fmt.Errorf("DPAPI decrypt: %w", err)
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	plain := unsafe.Slice(out.Data, out.Size)
	var r Record
	err = json.Unmarshal(plain, &r)
	if err != nil || r.SID != sid {
		return Record{}, errors.New("stored enrollment is invalid or SID mismatched")
	}
	return r, nil
}
func (s *ProtectedFileStore) Save(r Record) error {
	p, err := s.path(r.SID)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var in, out windows.DataBlob
	in = windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	if err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return fmt.Errorf("DPAPI encrypt: %w", err)
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	data := unsafe.Slice(out.Data, out.Size)
	f, err := os.CreateTemp(s.dir, r.SID+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err = f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = windows.MoveFileEx(windows.StringToUTF16Ptr(tmp), windows.StringToUTF16Ptr(p), windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
func (s *ProtectedFileStore) Delete(sid string) error {
	p, err := s.path(sid)
	if err != nil {
		return err
	}
	return os.Remove(p)
}
