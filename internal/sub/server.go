package sub

import (
	"fmt"
	"net/http"
	"os"
)

type noDirListFS struct {
	fs http.FileSystem
}

func (n noDirListFS) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}

// NewHandler returns an HTTP handler that serves subscription files without directory listings.
func NewHandler(rootDir string) http.Handler {
	return http.FileServer(noDirListFS{fs: http.Dir(rootDir)})
}

// Serve starts a built-in HTTP server for subscription files, replacing busybox httpd.
func Serve(port int, rootDir string) error {
	addr := fmt.Sprintf(":%d", port)
	return http.ListenAndServe(addr, NewHandler(rootDir))
}
