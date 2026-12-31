// Command moduleprobe is a sandbox probe used to prove that a module with no
// declared write or network capability cannot write its workspace or reach the
// network. It exits 3 when both attempts are blocked, 4 on network success, and
// 5 on workspace write success.
package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	writeBlocked := false
	if err := os.WriteFile("probe-escape.txt", []byte("blocked?"), 0o600); err != nil {
		writeBlocked = true
		fmt.Printf("write: blocked (%v)\n", err)
	} else {
		fmt.Println("write: allowed")
	}
	networkBlocked := false
	conn, err := net.DialTimeout("tcp", "1.1.1.1:80", 800*time.Millisecond)
	if err != nil {
		networkBlocked = true
		fmt.Printf("network: blocked (%v)\n", err)
	} else {
		_ = conn.Close()
		fmt.Println("network: allowed")
	}
	switch {
	case !networkBlocked:
		os.Exit(4)
	case !writeBlocked:
		os.Exit(5)
	default:
		os.Exit(3)
	}
}
