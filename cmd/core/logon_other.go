//go:build !windows

package main

import "errors"

func verifyLogin(string, string) (response, error) {
	return response{}, errors.New("RDP OTP verification is available only on Windows")
}
