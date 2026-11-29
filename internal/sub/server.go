package sub

import (
	"fmt"
	"net/http"
)

// Serve starts a built-in HTTP server for subscription files, replacing busybox httpd.
func Serve(port int, rootDir string) error {
	addr := fmt.Sprintf(":%d", port)
	fs := http.FileServer(http.Dir(rootDir))
	return http.ListenAndServe(addr, fs)
}
