package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/idmesh-labs/authority-go/idmesh"
)

const version = "0.1.0"

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		printUsage()
		return
	}
	if args[0] == "--version" {
		fmt.Println("idmeshctl " + version)
		return
	}
	cmd := args[0]
	switch cmd {
	case "health":
		base := "http://127.0.0.1:8080"
		if v, ok := idmesh.FlagValue(args, "--url"); ok {
			base = v
		}
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(base + "/healthz")
		if err != nil {
			fmt.Fprintf(os.Stderr, "idmeshctl: unhealthy: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "idmeshctl: unhealthy: HTTP %d\n", resp.StatusCode)
			os.Exit(1)
		}
		fmt.Printf("ok: %s", body)
	case "ca", "cert", "trust", "key", "bundle", "peer", "events", "backup":
		fmt.Printf("idmeshctl %s: not implemented yet (see docs/architecture.md)\n", cmd)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println("usage: idmeshctl <command> [options]")
	fmt.Println("commands: health [--url http://host:port]")
	fmt.Println("planned: ca cert trust key bundle peer events backup")
}
