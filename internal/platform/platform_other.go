//go:build !unix && !windows

package platform

import (
	"fmt"
	"os"
	"syscall"
)

var errUnsupported = fmt.Errorf("tunx only supports Linux hosts")

func IsRoot() bool {
	return false
}

func DetachedProcAttr() *syscall.SysProcAttr {
	return nil
}

func TerminatePID(int) error {
	return errUnsupported
}

func LockFile(*os.File) error {
	return errUnsupported
}
