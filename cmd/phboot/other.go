//go:build !linux

package main

import "fmt"

func main() {
	fmt.Println("phboot is the start-up program of the PocketHunter boot system (Linux only).")
}
