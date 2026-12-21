//go:build libvirt && !clavirt_break_glass

package main

import (
	"errors"
	"os"

	"github.com/glebvmx/clavirt/internal/httpserver"
)

func loadEmergencyRetirement() (func(*httpserver.Server) error, error) {
	if os.Getenv("CLAVIRT_RETIREMENT_GRANT") != "" || os.Getenv("CLAVIRT_RETIREMENT_GRANT_SHA256") != "" {
		return nil, errors.New("this build does not support emergency retirement")
	}
	return nil, nil
}
