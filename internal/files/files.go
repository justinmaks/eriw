// Package files creates the output files eriw writes.
package files

import (
	"os"
	"strconv"
)

// Create makes a new private file. It never overwrites, since the old file may
// be the only evidence of an incident, and never follows a link somebody left
// at that name. Under sudo the file belongs to the person who ran sudo, who
// otherwise could not read their own capture.
func Create(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
		gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
		if err1 == nil && err2 == nil {
			_ = f.Chown(uid, gid) // on the open file, so the path cannot be swapped
		}
	}
	return f, nil
}
