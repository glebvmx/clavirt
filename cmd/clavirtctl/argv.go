package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// reorderFlagsFirst moves flags (and their values) before positionals so that
// Python-style `cmd POS --flag VAL` works with the stdlib flag package, which
// stops parsing at the first positional.
//
// takesValue reports whether a long/short flag name expects a following argv.
func reorderFlagsFirst(args []string, takesValue func(name string) bool) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' && a != "-" {
			name, inline := flagName(a)
			flags = append(flags, a)
			if inline {
				continue
			}
			if takesValue(name) {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag %s needs an argument", a)
				}
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	out := make([]string, 0, len(flags)+len(pos))
	out = append(out, flags...)
	out = append(out, pos...)
	return out, nil
}

func flagName(arg string) (name string, inlineValue bool) {
	if strings.HasPrefix(arg, "--") {
		name = arg[2:]
	} else {
		name = arg[1:]
	}
	if i := strings.IndexByte(name, '='); i >= 0 {
		return name[:i], true
	}
	return name, false
}

func parseCmdFlags(name string, args []string, define func(*flag.FlagSet), takesValue func(string) bool) (*flag.FlagSet, []string, error) {
	reordered, err := reorderFlagsFirst(args, takesValue)
	if err != nil {
		return nil, nil, err
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	define(fs)
	if err := fs.Parse(reordered); err != nil {
		return nil, nil, err
	}
	return fs, fs.Args(), nil
}

func valueFlags(names ...string) func(string) bool {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	return func(name string) bool { return set[name] }
}
