// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"withmestra.com/agent/state"
)

const (
	// LogDir is the directory, in the state directory, that holds the agent's log.
	LogDir = "logs"
	// LogFile is the current log file; the one before it is LogFile + ".1".
	LogFile = "agent.log"
	// LogFileMax is the size at which the log rotates. With the previous file kept, the log never uses more
	// than twice this.
	LogFileMax = 1 << 20
	// LogUploadMax is how much of the log's end the logs command uploads, before compression.
	LogUploadMax = 1 << 20
)

// logFile is the agent's rotating log: agent.log, and agent.log.1 holding what came before it. It is an
// io.Writer for the logger. A write that fails is dropped: losing a log line must never stop the agent.
type logFile struct {
	dir  string
	max  int64
	mu   sync.Mutex
	f    *os.File
	size int64
}

func openLog(d *state.Dir, max int64) (*logFile, error) {
	l := &logFile{dir: d.Path(LogDir), max: max}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: log: %w", err)
	}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *logFile) path(suffix string) string { return filepath.Join(l.dir, LogFile+suffix) }

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path(""), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("agent: log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("agent: log: %w", err)
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Write appends p, first rotating the log when p would take the current file past its limit.
func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return len(p), nil
	}
	if l.size > 0 && l.size+int64(len(p)) > l.max {
		l.f.Close()
		l.f = nil
		if err := os.Rename(l.path(""), l.path(".1")); err != nil {
			os.Remove(l.path(""))
		}
		if err := l.open(); err != nil {
			return len(p), nil
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	if err != nil {
		return len(p), nil
	}
	return n, nil
}

// Close closes the file. Later writes are dropped.
func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Tail returns the last max bytes of the log across both files, oldest first. When that cuts a line in half the
// partial first line is dropped.
func (l *logFile) Tail(max int64) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var all []byte
	for _, suffix := range []string{".1", ""} {
		b, err := os.ReadFile(l.path(suffix))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("agent: log: %w", err)
		}
		all = append(all, b...)
	}
	if int64(len(all)) <= max {
		return all, nil
	}
	all = all[int64(len(all))-max:]
	if i := bytes.IndexByte(all, '\n'); i >= 0 {
		all = all[i+1:]
	}
	return all, nil
}

// gzipBytes compresses b.
func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
