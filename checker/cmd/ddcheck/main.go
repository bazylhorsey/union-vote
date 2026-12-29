// Command ddcheck re-counts an election from its public record.
package main

import (
	"fmt"
	"os"
	"time"

	"ddcheck/check"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ddcheck RECORD.json")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	start := time.Now()
	bad := false
	for _, c := range check.Verify(data) {
		mark := "-   "
		if c.OK != nil {
			mark = map[bool]string{true: "ok  ", false: "FAIL"}[*c.OK]
			bad = bad || !*c.OK
		}
		fmt.Printf("%s %-9s %s\n", mark, c.ID, c.Detail)
	}
	fmt.Printf("\nchecked in %v\n", time.Since(start).Round(time.Millisecond))
	if bad {
		os.Exit(1)
	}
}
