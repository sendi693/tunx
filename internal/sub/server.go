package sub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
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
	fsHandler := http.FileServer(noDirListFS{fs: http.Dir(rootDir)})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fsHandler.ServeHTTP(w, r)
	})
}

// Serve starts a built-in HTTP server for subscription files with production timeouts.
func Serve(port int, rootDir string) error {
	return ServeContext(context.Background(), port, rootDir)
}

// ServeContext starts the subscription HTTP server and shuts it down cleanly when ctx is cancelled.
func ServeContext(ctx context.Context, port int, rootDir string) error {
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           NewHandler(rootDir),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
