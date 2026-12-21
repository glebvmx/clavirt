package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/glebvmx/clavirt/internal/alb"
)

// renderALB emits the two Traefik documents from a resolved fixture or deployment
// model. It has no API, secret, filesystem or network access beyond standard I/O.
func renderALB(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 0 {
		return usagef("render-alb reads a single JSON configuration from stdin")
	}
	const maxInput = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	if err != nil {
		return err
	}
	if len(raw) > maxInput {
		return usagef("ALB configuration exceeds 1 MiB")
	}
	var cfg alb.TraefikConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF {
		return usagef("invalid ALB configuration JSON")
	}
	files, err := cfg.Render()
	if err != nil {
		return usagef("%v", err)
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(files)
}

func runRenderALB(args []string) int {
	if err := renderALB(args, os.Stdin, os.Stdout); err != nil {
		if isUsageErr(err) {
			writeUsageErr(err)
			return 2
		}
		fmt.Fprintln(os.Stderr, "could not read or write ALB configuration")
		return 1
	}
	return 0
}
