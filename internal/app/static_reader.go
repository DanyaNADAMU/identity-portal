package app

import (
	"bytes"
)

// bytesReader gives http.ServeContent a seekable reader over the embedded
// stylesheet, so range requests and If-Modified-Since keep working without
// writing the file to disk.
func bytesReader(b []byte) *bytes.Reader {
	return bytes.NewReader(b)
}
