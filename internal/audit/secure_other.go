//go:build !windows

package audit

func secureDirectory(string) error { return nil }
