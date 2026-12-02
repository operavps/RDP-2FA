package main

import (
	"encoding/json"
	"io"
	"os"

	"rdp-2fa/internal/coreapi"
)

type request = coreapi.Request
type response = coreapi.Response

func main() {
	defer func() {
		if recover() != nil {
			write(response{Error: "Core operation failed."})
		}
	}()
	var req request
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		write(response{Error: "Invalid request."})
		return
	}
	resp, err := handle(req)
	if err != nil {
		resp.Error = err.Error()
		write(resp)
		return
	}
	resp.OK = true
	write(resp)
}

func write(resp response) {
	_ = json.NewEncoder(os.Stdout).Encode(resp)
}
