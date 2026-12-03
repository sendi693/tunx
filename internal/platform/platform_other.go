//go:build !unix && !windows

package platform

import (
	"fmt"
	"os"
	"syscall"
)

var errUnsupported = fmt.Errorf("tunx only supports Linux hosts")

// IsRoot reports whether the current process runs as root.
func IsRoot() bool {
	return false
}

// DetachedProcAttr has no portable equivalent on this platform.
func DetachedProcAttr() *syscall.SysProcAttr {
	return nil
}

// TerminatePID is unsupported on this platform.
func TerminatePID(int) error {
	return errUnsupported
}

// LockFile is unsupported on this platform.
func LockFile(*os.File) error {
	return errUnsupported
}
