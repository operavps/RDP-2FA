//go:build !windows

package storage

type ProtectedFileStore struct{}

func NewProtectedFileStore(string) (*ProtectedFileStore, error) { return nil, ErrUnsupported }
func (*ProtectedFileStore) Load(string) (Record, error)         { return Record{}, ErrUnsupported }
func (*ProtectedFileStore) Save(Record) error                   { return ErrUnsupported }
func (*ProtectedFileStore) Delete(string) error                 { return ErrUnsupported }
func ListRecordSIDs(string) ([]string, error)                   { return nil, ErrUnsupported }
