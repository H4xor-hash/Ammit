// Package ingest reads logs as they are written.
package ingest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"
)

// MaxLine bounds memory use per line. Longer lines are dropped.
const MaxLine = 1 << 20

const headSize = 1024 // bytes that tell one file from another

// Position remembers how far a file was read, so that a restart goes on there.
type Position struct {
	Offset int64  `json:"offset"`
	Head   string `json:"head"` // hash of the first bytes, to recognize the file
	Size   int64  `json:"size"` // how many bytes Head covers
}

// Follower reads one file and what is added to it, across rotation.
type Follower struct {
	Path string
	// Start is where to begin. Nil means the end, so that old entries raise no
	// alerts on the first run.
	Start *Position
	// FromStart begins at the start of the file when Start is nil.
	FromStart bool
	Poll      time.Duration // default 500ms

	// Open is called for each file, before its first line, so that the format
	// can be detected again.
	Open func()
	// Line receives each complete line. A nil line was too long.
	Line func([]byte)
	// Error receives problems that may go away, such as a missing file.
	Error func(error)

	file    *os.File
	reader  *bufio.Reader
	offset  int64
	partial []byte
	long    bool
	started bool
	head    string // hash of the first bytes of the file last read
	moved   bool   // the path now names another file
}

// Run follows the file until ctx ends.
func (f *Follower) Run(ctx context.Context) {
	if f.Poll == 0 {
		f.Poll = 500 * time.Millisecond
	}
	defer f.close()
	last := "" // report the same problem once
	for {
		err := f.step(ctx)
		if err == nil {
			last = ""
		} else if err.Error() != last {
			last = err.Error()
			f.Error(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(f.Poll):
		}
	}
}

// Position returns where reading stands. Call it after Run returned.
func (f *Follower) Position() *Position {
	if !f.started {
		return nil
	}
	return &Position{Offset: f.offset, Head: f.head, Size: min(f.offset, headSize)}
}

func (f *Follower) step(ctx context.Context) error {
	if f.file == nil {
		if err := f.open(); err != nil {
			return err
		}
	}
	if err := f.read(ctx); err != nil {
		f.close()
		return err
	}
	now, err := os.Stat(f.Path)
	if err != nil {
		return nil // between two files of a rotation
	}
	old, err := f.file.Stat()
	if err != nil {
		f.close()
		return err
	}
	if !os.SameFile(old, now) {
		// The server writes to the old file until it is told to open the new
		// one. Move on one pass after the new one has something in it.
		if !f.moved {
			f.moved = now.Size() > 0
			return nil
		}
		f.close()
		return nil
	}
	if now.Size() < f.offset { // emptied in place
		f.close()
	}
	return nil
}

func (f *Follower) open() error {
	file, err := os.Open(f.Path)
	if err != nil {
		f.started = f.started || errors.Is(err, os.ErrNotExist) // a file that appears later is all new
		return err
	}
	f.file, f.offset, f.partial, f.long, f.moved = file, 0, nil, false, false
	f.Open()
	if !f.started {
		f.started = true
		if f.offset, err = f.begin(); err != nil {
			f.close()
			return err
		}
		if _, err = file.Seek(f.offset, io.SeekStart); err != nil {
			f.close()
			return err
		}
	}
	f.reader = bufio.NewReaderSize(file, 64<<10)
	return nil
}

// begin picks the first offset. Zeek names its columns in header lines, so
// those are read even when the rest is not.
func (f *Follower) begin() (int64, error) {
	info, err := f.file.Stat()
	if err != nil || f.Start == nil && f.FromStart {
		return 0, err
	}
	offset := info.Size()
	if f.Start != nil {
		head, err := headHash(f.Path, f.Start.Size)
		if err != nil || head != f.Start.Head || f.Start.Offset > offset {
			return 0, nil // rotated while the program was stopped
		}
		offset = f.Start.Offset
	}
	r := bufio.NewReader(io.LimitReader(f.file, 64<<10))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil || len(line) == 0 || line[0] != '#' {
			return offset, nil
		}
		f.Line(line)
	}
}

func (f *Follower) read(ctx context.Context) error {
	for ctx.Err() == nil {
		chunk, err := f.reader.ReadSlice('\n')
		if len(f.partial)+len(chunk) > MaxLine {
			f.partial, f.long = nil, true
		} else if !f.long {
			f.partial = append(f.partial, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			f.offset += int64(len(chunk))
			continue
		case errors.Is(err, io.EOF):
			f.offset += int64(len(chunk)) // an unfinished line waits for its end
			return nil
		case err != nil:
			return err
		}
		f.offset += int64(len(chunk))
		if f.long {
			f.Line(nil)
		} else if len(bytes.TrimSpace(f.partial)) > 0 {
			f.Line(f.partial)
		}
		f.partial, f.long = nil, false
	}
	return nil
}

func (f *Follower) close() {
	if f.file != nil {
		f.offset -= int64(len(f.partial)) // read an unfinished line again next time
		f.head, _ = hash(io.NewSectionReader(f.file, 0, headSize), min(f.offset, headSize))
		f.file.Close()
		f.file, f.partial = nil, nil
	}
}

func headHash(path string, n int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return hash(file, n)
}

func hash(r io.Reader, n int64) (string, error) {
	h := sha256.New()
	if got, err := io.Copy(h, io.LimitReader(r, n)); err != nil || got < n {
		return "", errors.New("file is shorter than before")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
