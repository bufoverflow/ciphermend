package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxSource  = 64 << 20
	maxFile    = 8 << 20
	maxFiles   = 20_000
	maxArchive = 96 << 20
)

var errSource = errors.New("invalid or unsupported source snapshot")

type snapshot map[string][]byte

func safeName(name string) bool {
	if len(name) > 1024 || !utf8.ValidString(name) || name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\x00\r\n\\:") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}

func (s snapshot) add(name string, size int64, r io.Reader, remaining *int64) error {
	if !safeName(name) || size < 0 || size > maxFile || size > *remaining || len(s) >= maxFiles {
		return errSource
	}
	if _, ok := s[name]; ok {
		return errSource
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return errSource
	}
	s[name] = b
	*remaining -= size
	return nil
}

func localSource(root string) (snapshot, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, errSource
	}
	defer dir.Close()
	s := snapshot{}
	remaining := int64(maxSource)
	err = fs.WalkDir(dir.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return errSource
		}
		if entry.IsDir() {
			if name == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return errSource
		}
		f, err := dir.Open(name)
		if err != nil {
			return errSource
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return errSource
		}
		return s.add(name, fi.Size(), f, &remaining)
	})
	return s, err
}

// Decode the controller's tarball into regular files only. Never extract
// untrusted paths on the supervisor. Bound both encoded and decoded streams.
func archiveSource(r io.Reader) (snapshot, error) {
	z, err := gzip.NewReader(io.LimitReader(r, maxArchive))
	if err != nil {
		return nil, errSource
	}
	defer z.Close()
	stream := &io.LimitedReader{R: z, N: maxArchive}
	tr := tar.NewReader(stream)
	s := snapshot{}
	remaining := int64(maxSource)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errSource
		}
		if h.Typeflag == tar.TypeDir && safeName(strings.TrimSuffix(h.Name, "/")) {
			continue
		}
		if h.Typeflag != tar.TypeReg || s.add(h.Name, h.Size, tr, &remaining) != nil {
			return nil, errSource
		}
	}
	// Verify the gzip trailer too, without decompressing unbounded padding.
	if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
		return nil, errSource
	}
	return s, nil
}

// Repack only regular files and normalized metadata for Docker stdin.
func (s snapshot) encode() ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(s)) {
		data := s[name]
		if !safeName(name) || tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}) != nil {
			return nil, errSource
		}
		if _, err := tw.Write(data); err != nil {
			return nil, errSource
		}
	}
	if err := tw.Close(); err != nil {
		return nil, errSource
	}
	return buf.Bytes(), nil
}

func (s snapshot) prepare(j Job) (snapshot, snapshot, error) {
	if !j.valid() {
		return nil, nil, errContract
	}
	if j.Runtime == "" {
		if len(s["go.mod"]) == 0 {
			return nil, nil, errContract
		}
		for name := range s {
			if strings.HasSuffix(name, "/go.mod") || name == "go.work" || strings.HasPrefix(name, "vendor/") {
				return nil, nil, errSource
			}
		}
	}
	base, candidate := maps.Clone(s), maps.Clone(s)
	for name, data := range j.Files {
		if strings.HasSuffix(name, "_test.go") || name == j.TestPath {
			if _, exists := s[name]; exists {
				return nil, nil, errContract
			}
			base[name] = data
		} else if j.Runtime != "" && len(s[name]) == 0 {
			return nil, nil, errContract
		}
		candidate[name] = data
	}
	return base, candidate, nil
}
