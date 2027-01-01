// Package ui holds the look the apps share: the base rules of their stylesheet,
// the theme picker and the Settings link in the nav.
package ui

import (
	"bytes"
	_ "embed"
	"fmt"
	"io/fs"
	"path"
)

// BaseCSS is the rules every app shares. It reads --accent, --accent-soft and
// --accent-text, which the app's own stylesheet sets, and leaves layout that
// differs between apps, such as the menu breakpoint, to the app.
//
//go:embed base.css
var BaseCSS string

// Assets is an app's static files with BaseCSS in front of its stylesheet. It
// is an fs.FS, so it serves, hashes and caches like the embed.FS it wraps.
type Assets struct {
	files      fs.FS
	stylesheet string
	css        []byte
}

// WithBase puts BaseCSS in front of the stylesheet at the given path in files.
// It panics if there is no such file, which any run of the app catches.
func WithBase(files fs.FS, stylesheet string) Assets {
	own, err := fs.ReadFile(files, stylesheet)
	if err != nil {
		panic(fmt.Sprintf("ui: %v", err))
	}
	return Assets{files: files, stylesheet: stylesheet, css: append([]byte(BaseCSS+"\n"), own...)}
}

// Open opens a file, the stylesheet with BaseCSS in front.
func (a Assets) Open(name string) (fs.File, error) {
	f, err := a.files.Open(name)
	if err != nil {
		return nil, err
	}
	switch name {
	case a.stylesheet:
		info, err := f.Stat()
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return &cssFile{Reader: bytes.NewReader(a.css), info: sized{info, int64(len(a.css))}}, nil
	case path.Dir(a.stylesheet):
		// A listing of its directory must give the new size too.
		if dir, ok := f.(fs.ReadDirFile); ok {
			return &cssDir{ReadDirFile: dir, assets: a}, nil
		}
	}
	return f, nil
}

// ReadFile reads a file, the stylesheet with BaseCSS in front.
func (a Assets) ReadFile(name string) ([]byte, error) {
	if name == a.stylesheet {
		return bytes.Clone(a.css), nil
	}
	return fs.ReadFile(a.files, name)
}

// cssFile is the joined stylesheet. The Reader lets http.FS seek in it.
type cssFile struct {
	*bytes.Reader
	info sized
}

func (f *cssFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *cssFile) Close() error               { return nil }

// sized is a file's info with another size.
type sized struct {
	fs.FileInfo
	size int64
}

func (s sized) Size() int64 { return s.size }

type cssDir struct {
	fs.ReadDirFile
	assets Assets
}

func (d *cssDir) ReadDir(n int) ([]fs.DirEntry, error) {
	entries, err := d.ReadDirFile.ReadDir(n)
	for i, e := range entries {
		if e.Name() != path.Base(d.assets.stylesheet) {
			continue
		}
		info, infoErr := e.Info()
		if infoErr != nil {
			return nil, infoErr
		}
		entries[i] = fs.FileInfoToDirEntry(sized{info, int64(len(d.assets.css))})
	}
	return entries, err
}
