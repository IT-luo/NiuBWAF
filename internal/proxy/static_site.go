package proxy

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

type staticSiteTransport struct {
	file http.RoundTripper
}

func (t staticSiteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return &http.Response{
			StatusCode: http.StatusMethodNotAllowed, Status: "405 Method Not Allowed",
			Header: http.Header{"Allow": []string{"GET, HEAD"}}, Body: http.NoBody, Request: r,
		}, nil
	}
	return t.file.RoundTrip(r)
}

type staticSiteFS struct {
	base, folder string
}

func (s staticSiteFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") {
		return nil, fs.ErrNotExist
	}
	if name != "." {
		for _, component := range strings.Split(name, "/") {
			if strings.HasPrefix(component, ".") {
				return nil, fs.ErrNotExist
			}
		}
	}
	info, err := os.Lstat(s.base)
	if err != nil || !info.IsDir() {
		return nil, fs.ErrNotExist
	}
	parent, err := os.OpenRoot(s.base)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	info, err = parent.Lstat(s.folder)
	if err != nil || !info.IsDir() {
		return nil, fs.ErrNotExist
	}
	root, err := parent.OpenRoot(s.folder)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = root.Close()
		}
	}()
	info, err = root.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		index, err := root.Stat(path.Join(name, "index.html"))
		if err != nil || !index.Mode().IsRegular() {
			return nil, fs.ErrNotExist
		}
	} else if !info.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	keep = true
	return &staticSiteFile{File: file, root: root}, nil
}

type staticSiteFile struct {
	*os.File
	root *os.Root
}

func (f *staticSiteFile) Close() error { return errors.Join(f.File.Close(), f.root.Close()) }

func (f *staticSiteFile) ReadDir(int) ([]fs.DirEntry, error) { return nil, fs.ErrPermission }
