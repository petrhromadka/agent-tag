// mkarchive writes the reproducible archives of a release with the standard library only: the
// same files, modes and time give the same bytes on any machine, whatever tar, gzip or zip it has.
// scripts/package-release.sh runs it (docs/install.md#linux-packages-and-archives).
//
//	go run ./scripts/mkarchive tgz -epoch N -o OUT.tar.gz MODE:DEST=SRC...
//	go run ./scripts/mkarchive zip -epoch N -o OUT.zip    MODE:DEST=SRC...
//	go run ./scripts/mkarchive gzip -o OUT.gz IN
//
// Every MODE:DEST=SRC puts the file SRC into the archive as DEST with the octal permission MODE
// (644 or 755). The directories of DEST are added as 755 entries. Entries are sorted by name,
// owned by root (numeric 0:0, no user or group name) and dated at -epoch, the build time as Unix
// seconds. A gzip stream has no file name and no time in its header.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type entry struct {
	dest string
	src  string
	mode os.FileMode
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mkarchive:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: mkarchive tgz|zip|gzip -o OUT [-epoch N] [MODE:DEST=SRC...]")
	}
	kind := args[0]
	fs := flag.NewFlagSet(kind, flag.ContinueOnError)
	out := fs.String("o", "", "the archive to write")
	epoch := fs.Int64("epoch", -1, "the time of every entry, Unix seconds")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-o OUT is required")
	}
	switch kind {
	case "gzip":
		if fs.NArg() != 1 {
			return errors.New("gzip takes one input file")
		}
		return gzipFile(fs.Arg(0), *out)
	case "tgz", "zip":
		if *epoch < 0 {
			return errors.New("-epoch N (Unix seconds) is required")
		}
		entries, err := parseEntries(fs.Args())
		if err != nil {
			return err
		}
		if kind == "tgz" {
			return writeTGZ(*out, *epoch, entries)
		}
		return writeZip(*out, *epoch, entries)
	default:
		return fmt.Errorf("unknown kind %q (want tgz, zip or gzip)", kind)
	}
}

func parseEntries(args []string) ([]entry, error) {
	if len(args) == 0 {
		return nil, errors.New("no files to archive")
	}
	seen := map[string]bool{}
	var entries []entry
	for _, a := range args {
		modeText, rest, ok := strings.Cut(a, ":")
		if !ok {
			return nil, fmt.Errorf("%q is not MODE:DEST=SRC", a)
		}
		dest, src, ok := strings.Cut(rest, "=")
		if !ok || dest == "" || src == "" {
			return nil, fmt.Errorf("%q is not MODE:DEST=SRC", a)
		}
		bits, err := strconv.ParseUint(modeText, 8, 12)
		mode := os.FileMode(bits)
		if err != nil || (mode != 0o644 && mode != 0o755) {
			return nil, fmt.Errorf("%q: the mode must be 644 or 755", a)
		}
		if path.IsAbs(dest) || path.Clean(dest) != dest || strings.HasPrefix(dest, "../") {
			return nil, fmt.Errorf("%q: the destination must be a clean relative path", dest)
		}
		if seen[dest] {
			return nil, fmt.Errorf("%q is listed twice", dest)
		}
		seen[dest] = true
		entries = append(entries, entry{dest: dest, src: src, mode: mode})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].dest < entries[j].dest })
	return entries, nil
}

// dirsOf lists the directories above the entries, shortest first, sorted by name.
func dirsOf(entries []entry) []string {
	set := map[string]bool{}
	for _, e := range entries {
		for d := path.Dir(e.dest); d != "."; d = path.Dir(d) {
			set[d] = true
		}
	}
	dirs := make([]string, 0, len(set))
	for d := range set {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return dirs
}

func writeTGZ(out string, epoch int64, entries []entry) (err error) {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	gz, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	mtime := time.Unix(epoch, 0).UTC()
	for _, d := range dirsOf(entries) {
		hdr := &tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: mtime, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if err := addTarFile(tw, e, mtime); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func addTarFile(tw *tar.Writer, e entry, mtime time.Time) error {
	src, err := os.Open(e.src)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", e.src)
	}
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: e.dest, Mode: int64(e.mode), Size: info.Size(), ModTime: mtime, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, src)
	return err
}

func writeZip(out string, epoch int64, entries []entry) (err error) {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	zw := zip.NewWriter(f)
	mtime := time.Unix(epoch, 0).UTC()
	for _, d := range dirsOf(entries) {
		hdr := &zip.FileHeader{Name: d + "/", Method: zip.Store, Modified: mtime}
		hdr.SetMode(0o755 | os.ModeDir)
		if _, err := zw.CreateHeader(hdr); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if err := addZipFile(zw, e, mtime); err != nil {
			return err
		}
	}
	return zw.Close()
}

func addZipFile(zw *zip.Writer, e entry, mtime time.Time) error {
	src, err := os.Open(e.src)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", e.src)
	}
	hdr := &zip.FileHeader{Name: e.dest, Method: zip.Deflate, Modified: mtime}
	hdr.SetMode(e.mode)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, src)
	return err
}

func gzipFile(in, out string) (err error) {
	src, err := os.Open(in)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.Create(out)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	gz, err := gzip.NewWriterLevel(dst, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := io.Copy(gz, src); err != nil {
		return err
	}
	return gz.Close()
}
