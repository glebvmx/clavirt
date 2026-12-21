//go:build !go1.27

package main

import "errors"

func runProjectInit(args []string) error {
	return errors.New("post-quantum project initialization requires Go 1.27 or later")
}

func runProjectRenew(args []string) error {
	return errors.New("post-quantum project renewal requires Go 1.27 or later")
}

func runProjectImport(args []string) error {
	return errors.New("post-quantum project import requires Go 1.27 or later")
}

func runProjectStatus(args []string) error {
	return errors.New("post-quantum project status requires Go 1.27 or later")
}

func runProjectRecovery(args []string, restore bool) error {
	return errors.New("post-quantum project recovery requires Go 1.27 or later")
}

func runProjectAdoption(args []string) error {
	return errors.New("G4 to G5 adoption requires Go 1.27 or later")
}

func runProjectRollover(args []string) error {
	return errors.New("post-quantum PKI requires Go 1.27 or later")
}
