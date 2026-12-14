//go:build !cgo

// When cgo is disabled the real c-shared entry (main.go) is excluded; this
// stub keeps `go build ./...` and `go test ./...` working for the rest of
// the repository.
package main

func main() {}
