//go:build go1.27

package main

import (
	"github.com/glebvmx/clavirt/internal/projectpki"
	"os"
)

func runProjectInit(args []string) error {
	return projectpki.RunInit(args, os.Stdout, os.Stderr)
}

func runProjectRenew(args []string) error { return projectpki.RunRenew(args, os.Stdout, os.Stderr) }

func runProjectImport(args []string) error { return projectpki.RunImport(args, os.Stderr) }

func runProjectStatus(args []string) error { return projectpki.RunStatus(args, os.Stdout, os.Stderr) }

func runProjectRecovery(args []string, restore bool) error {
	return projectpki.RunRecovery(args, restore, os.Stderr)
}

func runProjectAdoption(args []string) error {
	return projectpki.RunAdoption(args, os.Stdout, os.Stderr)
}

func runProjectRollover(args []string) error {
	return projectpki.RunRollover(args, os.Stdout, os.Stderr)
}
