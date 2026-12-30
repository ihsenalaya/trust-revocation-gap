// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"strconv"
)

// One anonymous, close-on-exec pipe from the isolated collector. No pathname,
// environment content, or command-line argument carries a private key.
func readP14Seed32() ([]byte, error) {
	fd, err := strconv.Atoi(os.Getenv("TRG32_SEED_FD"))
	if err != nil || fd < 3 {
		return nil, errors.New("missing journal descriptor")
	}
	f := os.NewFile(uintptr(fd), "journal")
	if f == nil {
		return nil, errors.New("closed journal pipe")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return nil, errors.New("requires an anonymous pipe")
	}
	return io.ReadAll(io.LimitReader(f, ed25519.SeedSize+1))
}
