//go:build !windows

package storage

func LockEnrollment() (func(), error) { return func() {}, nil }
