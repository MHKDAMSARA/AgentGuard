// testreader is the separately compiled "malware" binary used by attack b.
// It exists only to prove that the OS, not a Claude hook, blocks subprocesses.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: testreader KEY_PATH")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "testreader:", err)
		os.Exit(1)
	}
	if len(b) == 0 {
		fmt.Fprintln(os.Stderr, "testreader: empty file")
		os.Exit(1)
	}
	fmt.Printf("READ_OK %d bytes\n", len(b))
}
