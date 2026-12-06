// SPDX-License-Identifier: Apache-2.0

// Package fetch downloads a file so that a dropped connection costs only the
// missing bytes: the body is written to "<dst>.part", an interrupted download
// is continued from there with a Range request, and the file only appears at
// its final name once it is complete and (when a hash is given) verified.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// PartSuffix is appended to the destination name while a download is unfinished.
const PartSuffix = ".part"

// MetaSuffix names the file beside the partial file that records the server's
// validator (ETag or Last-Modified) for the bytes already received.
const MetaSuffix = ".part.meta"

// validator identifies the version of the content a partial file came from.
type validator struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

func (v validator) ifRange() string {
	if v.ETag != "" {
		return v.ETag
	}
	return v.LastModified
}

// validatorOf takes the validator from response headers. A weak ETag cannot
// be used in If-Range, so it is ignored in favour of Last-Modified.
func validatorOf(h http.Header) validator {
	var v validator
	if e := h.Get("ETag"); e != "" && !strings.HasPrefix(e, "W/") {
		v.ETag = e
	}
	if v.ETag == "" {
		v.LastModified = h.Get("Last-Modified")
	}
	return v
}

func readValidator(dst string) validator {
	var v validator
	if b, err := os.ReadFile(dst + MetaSuffix); err == nil {
		json.Unmarshal(b, &v)
	}
	return v
}

// writeValidator replaces the validator file atomically, so a crash leaves
// the old content or the new, never half of it.
func writeValidator(dst string, v validator) error {
	if v == (validator{}) {
		os.Remove(dst + MetaSuffix)
		return nil
	}
	b, _ := json.Marshal(v)
	tmp := dst + MetaSuffix + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst+MetaSuffix); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// afterTruncate is a test seam run on a 200 after the old partial file and
// validator are gone and before the new ones are written. A non-nil error
// aborts the attempt, as a crash would.
var afterTruncate func() error

// discard removes a partial file and its validator.
func discard(part string) {
	os.Remove(part)
	os.Remove(strings.TrimSuffix(part, PartSuffix) + MetaSuffix)
}

// ToFile downloads url to dst. See Download for the details.
func ToFile(ctx context.Context, client *http.Client, url, dst, wantSHA256 string, maxSize int64) error {
	_, _, err := Download(ctx, client, url, dst, wantSHA256, maxSize)
	return err
}

// Download fetches url into dst and returns the SHA-256 (lowercase hex) and size of what it stored.
//
// Bytes already in dst+".part" are kept and requested again with a Range
// header; a server that ignores Range simply restarts the file. A download
// that is cut short keeps its partial file and returns an error, so the next
// call resumes. A body longer than maxSize (when maxSize > 0), or one whose
// hash differs from wantSHA256 (when not empty), is deleted and refused.
// dst is only created, by rename, from a complete verified file.
func Download(ctx context.Context, client *http.Client, url, dst, wantSHA256 string, maxSize int64) (string, int64, error) {
	if client == nil {
		client = http.DefaultClient
	}
	part := dst + PartSuffix
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", 0, fmt.Errorf("fetch: %w", err)
	}
	// A second attempt without Range covers a stale or mismatched partial file.
	for attempt := 0; attempt < 2; attempt++ {
		retry, err := fetchOnce(ctx, client, url, dst, wantSHA256 != "", maxSize)
		if retry {
			continue
		}
		if err != nil {
			return "", 0, err
		}
		break
	}
	sum, size, err := hashFile(part)
	if err != nil {
		return "", 0, fmt.Errorf("fetch: %w", err)
	}
	if maxSize > 0 && size > maxSize {
		discard(part)
		return "", 0, fmt.Errorf("fetch: %s is larger than the %d byte limit", redactURL(url), maxSize)
	}
	if wantSHA256 != "" && sum != strings.ToLower(wantSHA256) {
		discard(part)
		return "", 0, fmt.Errorf("fetch: %s has sha256 %s, want %s", redactURL(url), sum, wantSHA256)
	}
	if err := os.Rename(part, dst); err != nil {
		return "", 0, fmt.Errorf("fetch: %w", err)
	}
	os.Remove(dst + MetaSuffix)
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return "", 0, fmt.Errorf("fetch: %w", err)
	}
	return sum, size, nil
}

// fetchOnce makes one request and appends the body to the partial file of
// dst. retry is true when the partial file was thrown away and a fresh
// request should be made. A partial file is only continued when the server
// can confirm it is still the same content: with If-Range and the validator
// saved from the first response, or, with no validator, when the caller will
// check the whole file against a known hash.
func fetchOnce(ctx context.Context, client *http.Client, url, dst string, hashKnown bool, maxSize int64) (retry bool, err error) {
	part := dst + PartSuffix
	var have int64
	if st, err := os.Stat(part); err == nil {
		have = st.Size()
	}
	v := readValidator(dst)
	if have > 0 && ((maxSize > 0 && have > maxSize) || (v == (validator{}) && !hashKnown)) {
		discard(part)
		have = 0
		v = validator{}
	}
	if have == 0 {
		discard(part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, fmt.Errorf("fetch: %w", scrubErr(err, url))
	}
	if have > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
		if ir := v.ifRange(); ir != "" {
			req.Header.Set("If-Range", ir)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("fetch: %w", scrubErr(err, url))
	}
	defer resp.Body.Close()

	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	switch resp.StatusCode {
	case http.StatusOK:
		// A whole new body: the partial file, if any, is not part of it.
		// The old bytes and their validator go first; the new validator is
		// only written once the file holds nothing but new bytes, so a crash
		// in between can never pair old bytes with the new validator.
		have = 0
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		discard(part)
		if afterTruncate != nil {
			if err := afterTruncate(); err != nil {
				return false, fmt.Errorf("fetch: %w", err)
			}
		}
	case http.StatusPartialContent:
		if start, ok := rangeStart(resp.Header.Get("Content-Range")); !ok || start != have {
			discard(part)
			return true, nil
		}
	case http.StatusRequestedRangeNotSatisfiable:
		if have == 0 {
			return false, fmt.Errorf("fetch: %s: %s", redactURL(url), resp.Status)
		}
		// The partial file may already be the whole file, or be stale;
		// start over rather than guess.
		discard(part)
		return true, nil
	default:
		return false, fmt.Errorf("fetch: %s: %s", redactURL(url), resp.Status)
	}
	if maxSize > 0 && resp.ContentLength >= 0 && have+resp.ContentLength > maxSize {
		discard(part)
		return false, fmt.Errorf("fetch: %s is larger than the %d byte limit", redactURL(url), maxSize)
	}
	f, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return false, fmt.Errorf("fetch: %w", err)
	}
	if resp.StatusCode == http.StatusOK {
		if err := writeValidator(dst, validatorOf(resp.Header)); err != nil {
			f.Close()
			discard(part)
			return false, fmt.Errorf("fetch: %w", err)
		}
	}
	var body io.Reader = resp.Body
	if maxSize > 0 {
		body = io.LimitReader(resp.Body, maxSize-have+1)
	}
	n, copyErr := io.Copy(f, body)
	syncErr := f.Sync()
	closeErr := f.Close()
	if maxSize > 0 && have+n > maxSize {
		discard(part)
		return false, fmt.Errorf("fetch: %s is larger than the %d byte limit", redactURL(url), maxSize)
	}
	// Bytes received before an error stay in the partial file for the next try.
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		return false, fmt.Errorf("fetch: %s: %w", redactURL(url), scrubErr(err, url))
	}
	return false, nil
}

// rangeStart reads N from a "bytes N-M/T" Content-Range value.
func rangeStart(v string) (int64, bool) {
	rest, ok := strings.CutPrefix(v, "bytes ")
	if !ok {
		return 0, false
	}
	first, _, ok := strings.Cut(rest, "-")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(first, 10, 64)
	return n, err == nil && n >= 0
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// redactURL reduces a URL to scheme and host, plus the extension of the last
// path element. Bundle URLs carry a download credential in the path or query,
// so nothing else may reach an error string, which ends up in the status.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<url>"
	}
	return u.Scheme + "://" + u.Host + "/\u2026" + path.Ext(u.Path)
}

type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// scrubErr returns err with every URL it names, and each *url.Error's URL,
// redacted in its text. The original error stays reachable through Unwrap.
func scrubErr(err error, urls ...string) error {
	if err == nil {
		return nil
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if ue, ok := e.(*url.Error); ok {
			urls = append(urls, ue.URL)
		}
	}
	msg := err.Error()
	for _, u := range urls {
		if u != "" {
			msg = strings.ReplaceAll(msg, u, redactURL(u))
		}
	}
	return &scrubbedError{msg: msg, err: err}
}
