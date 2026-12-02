//go:build !windows

package audit

import (
	"errors"
	"time"
)

func LatestSecurityRecordID() (uint64, error) {
	return 0, errors.New("Windows Security events are available only on Windows")
}

func SecurityLogonsAfter(uint64, int) ([]SecurityLogonEvent, uint64, bool, error) {
	return nil, 0, false, errors.New("Windows Security events are available only on Windows")
}

func LatestRDPSessionRecordID() (uint64, error) {
	return 0, errors.New("RDP session events are available only on Windows")
}

func FirstRDPSessionRecordIDAfter(time.Time) (uint64, bool, error) {
	return 0, false, errors.New("RDP session events are available only on Windows")
}

func RDPSessionLogonsAfter(uint64, int) ([]RDPSessionEvent, uint64, bool, error) {
	return nil, 0, false, errors.New("RDP session events are available only on Windows")
}
