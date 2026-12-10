// nmapnorm converts an nmap XML report to WICKET unified JSON records.
//
// Usage:
//
//	nmap -oX - 192.168.56.0/24 | nmapnorm            # JSONL on stdout
//	nmapnorm -file scan.xml -indent                  # pretty JSON from a file
//
// Exit codes: 0 ok, 2 input/parse error. Never outputs partial records on
// error: bad input = no output + non-zero exit.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"wicket/normalize"
)

func main() {
	file := flag.String("file", "", "path to nmap XML file (default: stdin)")
	indent := flag.Bool("indent", false, "pretty-print the JSON array")
	flag.Parse()

	var r *os.File
	if *file == "" {
		r = os.Stdin
	} else {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nmapnorm: %v\n", err)
			os.Exit(2)
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	records, err := normalize.ParseNmapXML(r)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nmapnorm: %v\n", err)
		os.Exit(2)
	}

	var out []byte
	if *indent {
		out, err = json.MarshalIndent(records, "", "  ")
	} else {
		out, err = json.Marshal(records)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nmapnorm: %v\n", err)
		os.Exit(2)
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "nmapnorm: writing output: %v\n", strings.TrimSpace(err.Error()))
		os.Exit(2)
	}
}
