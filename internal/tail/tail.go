// Package tail follows a growing log file by polling, surviving
// truncation and rotation without inotify or other platform hooks.
package tail

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

// Options control Follow.
type Options struct {
	// Interval between polls once the reader hits end of file.
	Interval time.Duration
	// FromStart reads existing content first instead of seeking to the end.
	FromStart bool
}

// Follow calls fn for every complete line appended to path until ctx is
// done. A partial trailing line is held back until its newline arrives.
func Follow(ctx context.Context, path string, opt Options, fn func(string)) error {
	if opt.Interval <= 0 {
		opt.Interval = 500 * time.Millisecond
	}
	f, info, err := open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var offset int64
	if !opt.FromStart {
		if offset, err = f.Seek(0, io.SeekEnd); err != nil {
			return err
		}
	}
	r := bufio.NewReader(f)
	var partial strings.Builder

	for {
		line, err := r.ReadString('\n')
		offset += int64(len(line))
		if err == nil {
			partial.WriteString(line)
			fn(strings.TrimRight(partial.String(), "\r\n"))
			partial.Reset()
			continue
		}
		if !errors.Is(err, io.EOF) {
			return err
		}
		partial.WriteString(line)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(opt.Interval):
		}

		cur, statErr := os.Stat(path)
		switch {
		case statErr != nil:
			// Mid-rotation: the old name is gone and the new one is not
			// there yet. Keep reading the open handle.
		case !os.SameFile(info, cur):
			_ = f.Close()
			if f, info, err = open(path); err != nil {
				return err
			}
			offset = 0
			partial.Reset()
			r.Reset(f)
		case cur.Size() < offset:
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			offset = 0
			partial.Reset()
			r.Reset(f)
		}
	}
}

func open(path string) (*os.File, os.FileInfo, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the log to follow
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}
