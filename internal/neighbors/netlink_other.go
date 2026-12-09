//go:build !linux

package neighbors

import "errors"

func readNetlink() ([]Entry, error) {
	return nil, errors.New("reading the neighbor table needs Linux")
}
