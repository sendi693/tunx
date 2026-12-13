package platform

import "os"

// InteractiveOutput keeps credentials out of redirected CLI output.
func InteractiveOutput(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
