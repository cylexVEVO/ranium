package server

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// remoteZip reads single files out of a zip archive on a web server, with
// range requests. The largest advisory archive is about 1 GB while a day's
// changes are a few per cent of it, so this keeps the archive off the disk and
// refreshes small. The checksums in the archive's directory tell which files
// have changed.
//
// archive/zip isn't used because it doesn't expose where a file starts, which
// is needed to fetch neighboring files with one request.
type remoteZip struct {
	client *http.Client
	url    string
	etag   string
	size   int64
	date   time.Time // Last-Modified

	files []zipFile // by offset
	bytes atomic.Int64
}

type zipFile struct {
	name        string
	crc         uint32
	size        int64 // unpacked
	packed      int64
	method      uint16
	offset, end int64 // where the file's part of the archive starts and ends
}

const (
	maxZipSize      = 4 << 30
	maxZipDirectory = 256 << 20
	maxZipFiles     = 1_000_000
	maxZipFile      = 32 << 20 // packed or unpacked; the largest today is 6 MB

	zipRun      = 32 << 20 // most to ask for in one request
	zipGap      = 64 << 10 // skipping this much is cheaper than another request
	zipFetchers = 6
	zipTimeout  = 10 * time.Minute // per request
	zipRetries  = 4
)

// errChanged means that the archive was replaced while it was being read.
var errChanged = errors.New("the archive changed during the download")

// head looks at the archive without reading it.
func (z *remoteZip) head(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, z.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ranium-server")
	res, err := z.client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", z.url, res.Status)
	}
	z.etag, z.size = res.Header.Get("ETag"), res.ContentLength
	z.date, _ = http.ParseTime(res.Header.Get("Last-Modified"))
	if z.etag == "" || z.size <= 0 {
		return fmt.Errorf("%s doesn't report the archive's size and version", z.url)
	}
	if z.size > maxZipSize {
		return fmt.Errorf("the archive is too large (%d MB)", z.size>>20)
	}
	return nil
}

// open requests bytes from start up to end of the version head has seen.
func (z *remoteZip) open(ctx context.Context, start, end int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, z.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ranium-server")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end-1))
	req.Header.Set("If-Match", z.etag)
	res, err := z.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case res.StatusCode == http.StatusPreconditionFailed, res.StatusCode == http.StatusPartialContent && res.Header.Get("ETag") != z.etag:
		err = errChanged
	case res.StatusCode == http.StatusOK:
		err = errors.New("the advisory server doesn't support range requests")
	case res.StatusCode != http.StatusPartialContent:
		err = fmt.Errorf("%s answered %s", z.url, res.Status)
	}
	if err != nil {
		res.Body.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{countReader{io.LimitReader(res.Body, end-start), &z.bytes}, res.Body}, nil
}

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (z *remoteZip) read(ctx context.Context, start, end int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, zipTimeout)
	defer cancel()
	r, err := z.open(ctx, start, end)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, end-start)
	_, err = io.ReadFull(r, b)
	return b, err
}

var errZip = errors.New("not a valid zip archive")

// readDirectory reads the list of files from the end of the archive.
func (z *remoteZip) readDirectory(ctx context.Context) error {
	le := binary.LittleEndian
	const eocdLen, locatorLen, eocd64Len = 22, 20, 56
	tailStart := max(0, z.size-eocdLen-locatorLen-0xffff) // it may end in a comment
	tail, err := z.read(ctx, tailStart, z.size)
	if err != nil {
		return err
	}
	at := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if at < 0 || len(tail)-at < eocdLen {
		return errZip
	}
	e := tail[at:]
	count, size, start := uint64(le.Uint16(e[10:])), uint64(le.Uint32(e[12:])), uint64(le.Uint32(e[16:]))
	if count == 0xffff || size == 0xffffffff || start == 0xffffffff {
		if at < locatorLen || string(tail[at-locatorLen:at-locatorLen+4]) != "PK\x06\x07" {
			return errZip
		}
		pos := le.Uint64(tail[at-locatorLen+8:])
		if pos > uint64(z.size-eocd64Len) {
			return errZip
		}
		e, err := z.read(ctx, int64(pos), int64(pos)+eocd64Len)
		if err != nil {
			return err
		}
		if string(e[:4]) != "PK\x06\x06" {
			return errZip
		}
		count, size, start = le.Uint64(e[32:]), le.Uint64(e[40:]), le.Uint64(e[48:])
	}
	if size > maxZipDirectory || count > maxZipFiles {
		return errors.New("the archive's directory is too large")
	}
	if start > uint64(z.size) || size > uint64(z.size)-start {
		return errZip
	}

	ctx, cancel := context.WithTimeout(ctx, zipTimeout)
	defer cancel()
	body, err := z.open(ctx, int64(start), int64(start+size))
	if err != nil {
		return err
	}
	defer body.Close()
	r := bufio.NewReaderSize(body, 64<<10)
	z.files = make([]zipFile, 0, count)
	head := make([]byte, 46)
	var rest []byte
	for range count {
		if _, err := io.ReadFull(r, head); err != nil {
			return err
		}
		if string(head[:4]) != "PK\x01\x02" {
			return errZip
		}
		nameLen, extraLen, commentLen := int(le.Uint16(head[28:])), int(le.Uint16(head[30:])), int(le.Uint16(head[32:]))
		rest = slices.Grow(rest[:0], nameLen+extraLen+commentLen)[:nameLen+extraLen+commentLen]
		if _, err := io.ReadFull(r, rest); err != nil {
			return err
		}
		f := zipFile{name: string(rest[:nameLen]), crc: le.Uint32(head[16:]), method: le.Uint16(head[10:])}
		values := [3]uint64{uint64(le.Uint32(head[24:])), uint64(le.Uint32(head[20:])), uint64(le.Uint32(head[42:]))}
		for extra := rest[nameLen : nameLen+extraLen]; len(extra) >= 4; {
			id, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
			if n > len(extra)-4 {
				break
			}
			if id == 1 { // zip64: the values that didn't fit, in this order
				field := extra[4 : 4+n]
				for i := range values {
					if values[i] == 0xffffffff && len(field) >= 8 {
						values[i], field = le.Uint64(field), field[8:]
					}
				}
			}
			extra = extra[4+n:]
		}
		if values[0] > maxZipFile || values[1] > maxZipFile {
			return fmt.Errorf("%.80q is too large", f.name)
		}
		if values[2] >= start {
			return errZip
		}
		f.size, f.packed, f.offset = int64(values[0]), int64(values[1]), int64(values[2])
		z.files = append(z.files, f)
	}
	slices.SortFunc(z.files, func(a, b zipFile) int { return cmp.Compare(a.offset, b.offset) })
	for i := range z.files {
		z.files[i].end = int64(start)
		if i+1 < len(z.files) {
			z.files[i].end = z.files[i+1].offset
		}
		if z.files[i].end-z.files[i].offset > maxZipFile+1<<20 {
			// Unused space; the file itself is within the limit checked above.
			z.files[i].end = min(z.files[i].end, z.files[i].offset+z.files[i].packed+1<<18)
		}
	}
	return nil
}

// zipRuns groups files, in archive order, into those to get with one request.
func zipRuns(files []zipFile) (runs [][]zipFile, bytes int64) {
	for len(files) > 0 {
		n := 1
		for n < len(files) && files[n].offset-files[n-1].end <= zipGap && files[n].end-files[0].offset <= zipRun {
			n++
		}
		bytes += files[n-1].end - files[0].offset
		runs, files = append(runs, files[:n]), files[n:]
	}
	return runs, bytes
}

// fetch unpacks files, which must be in archive order, and calls use for each
// one. use runs on several goroutines, and must not keep the data.
func (z *remoteZip) fetch(ctx context.Context, files []zipFile, use func(zipFile, []byte) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	runs, _ := zipRuns(files)
	next := make(chan []zipFile)
	var wg sync.WaitGroup
	for range zipFetchers {
		wg.Go(func() {
			u := &unzipper{}
			for run := range next {
				if err := z.fetchRun(ctx, run, u, use); err != nil {
					cancel(err)
					return
				}
			}
		})
	}
send:
	for _, run := range runs {
		select {
		case next <- run:
		case <-ctx.Done():
			break send
		}
	}
	close(next)
	wg.Wait()
	return context.Cause(ctx)
}

// fetchRun reads files with one request, or continues with another one from
// where the connection broke.
func (z *remoteZip) fetchRun(ctx context.Context, files []zipFile, u *unzipper, use func(zipFile, []byte) error) error {
	failures := 0
	for {
		done, retry, err := z.tryRun(ctx, files, u, use)
		files = files[done:]
		if err == nil {
			return nil
		}
		if done > 0 {
			failures = 0
		}
		failures++
		if !retry || failures > zipRetries || ctx.Err() != nil {
			return err
		}
		select {
		case <-time.After(time.Duration(failures*failures) * time.Second):
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (z *remoteZip) tryRun(ctx context.Context, files []zipFile, u *unzipper, use func(zipFile, []byte) error) (done int, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, zipTimeout)
	defer cancel()
	pos := files[0].offset
	body, err := z.open(ctx, pos, files[len(files)-1].end)
	if err != nil {
		return 0, !errors.Is(err, errChanged), err
	}
	defer body.Close()
	for _, f := range files {
		if _, err := io.CopyN(io.Discard, body, f.offset-pos); err != nil {
			return done, true, err
		}
		u.raw = slices.Grow(u.raw[:0], int(f.end-f.offset))[:f.end-f.offset]
		if _, err := io.ReadFull(body, u.raw); err != nil {
			return done, true, err
		}
		pos = f.end
		data, err := u.unpack(f)
		if err == nil {
			err = use(f, data)
		}
		if err != nil {
			return done, false, fmt.Errorf("%.80q: %w", f.name, err)
		}
		done++
	}
	return done, false, nil
}

type unzipper struct {
	raw  []byte
	out  bytes.Buffer
	flat io.ReadCloser
}

func (u *unzipper) unpack(f zipFile) ([]byte, error) {
	b := u.raw
	if len(b) < 30 || string(b[:4]) != "PK\x03\x04" {
		return nil, errZip
	}
	start := 30 + int64(binary.LittleEndian.Uint16(b[26:])) + int64(binary.LittleEndian.Uint16(b[28:]))
	if start+f.packed > int64(len(b)) {
		return nil, errZip
	}
	packed := bytes.NewReader(b[start : start+f.packed])
	u.out.Reset()
	var r io.Reader = packed
	switch f.method {
	case 0:
	case 8:
		if u.flat == nil {
			u.flat = flate.NewReader(packed)
		} else if err := u.flat.(flate.Resetter).Reset(packed, nil); err != nil {
			return nil, err
		}
		r = u.flat
	default:
		return nil, errors.New("unknown compression method " + strconv.Itoa(int(f.method)))
	}
	// Whatever the data says, stop after the size in the directory.
	if _, err := io.Copy(&u.out, io.LimitReader(r, f.size+1)); err != nil {
		return nil, err
	}
	if int64(u.out.Len()) != f.size || crc32.ChecksumIEEE(u.out.Bytes()) != f.crc {
		return nil, errors.New("damaged file")
	}
	return u.out.Bytes(), nil
}
