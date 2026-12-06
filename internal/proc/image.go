package proc

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Image is what the operating system will execute for a command file: the
// executable image (what EDR records as the process image) and, when the
// file is a script, the script it runs.
type Image struct {
	// Path is the absolute path of the executable image.
	Path string
	// Script is the absolute path of the script file, or "" when the file
	// is itself an executable image.
	Script string
}

// ResolveImage returns the image the OS runs for the executable file at
// path (an absolute path, as found by exec.LookPath):
//
//   - a Unix script starting with "#!" runs its interpreter; "#!/usr/bin/env
//     name" runs name from PATH;
//   - a Windows .bat or .cmd file runs the command processor cmd.exe.
//
// Anything else is its own image. Nested interpreters are not followed.
func ResolveImage(path string) (Image, error) {
	if s := scriptHost(path); s != "" {
		return Image{Path: s, Script: path}, nil
	}
	if runtime.GOOS == "windows" {
		return Image{Path: path}, nil
	}
	img, err := interpreter(path)
	if err != nil || img == "" {
		return Image{Path: path}, err
	}
	return Image{Path: img, Script: path}, nil
}

// interpreter returns the interpreter named by a "#!" line, or "".
func interpreter(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	head = head[:n]
	if !bytes.HasPrefix(head, []byte("#!")) {
		return "", nil
	}
	line, _, _ := bytes.Cut(head[2:], []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return "", nil
	}
	interp := fields[0]
	if filepath.Base(interp) == "env" {
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "-") || strings.Contains(f, "=") {
				continue
			}
			if p, err := exec.LookPath(f); err == nil {
				interp = p
			}
			break
		}
	}
	if abs, err := filepath.Abs(interp); err == nil {
		interp = abs
	}
	return interp, nil
}
