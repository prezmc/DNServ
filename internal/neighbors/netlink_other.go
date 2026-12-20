//go:build !linux

package neighbors

import "errors"

func readNetlink() ([]Entry, error) {
	return nil, errors.New("reading the neighbor table needs Linux")
}

// Link is one network interface (see the Linux version).
type Link struct {
	Name  string
	Kind  string
	Flags uint32
}

func readLinks() ([]Link, error) {
	return nil, errors.New("reading interfaces needs Linux")
}
