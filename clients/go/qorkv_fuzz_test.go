package qorkv

import (
	"bufio"
	"bytes"
	"testing"
)

// FuzzReadReply fuzzes the Go client's RESP2/3 reply parser against arbitrary untrusted byte streams
// to ensure it never panics on malformed or truncated frames.
func FuzzReadReply(f *testing.F) {
	f.Add([]byte("+OK\r\n"))
	f.Add([]byte("-ERR unknown command\r\n"))
	f.Add([]byte(":42\r\n"))
	f.Add([]byte("$5\r\nhello\r\n"))
	f.Add([]byte("$-1\r\n"))
	f.Add([]byte("*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n"))
	f.Add([]byte("*999999999\r\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		c := &Client{
			r: bufio.NewReader(bytes.NewReader(data)),
		}
		_, _ = c.readReply()
	})
}
