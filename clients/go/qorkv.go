package qorkv

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Options configures a zero-dependency QorKV TCP or TLS 1.3 / mTLS client.
type Options struct {
	Addr       string
	TenantUser string
	Token      string
	TLSConfig  *tls.Config
	Timeout    time.Duration
}

// Client is a RESP2/3 client for QorKV with pipelining and native command helpers.
type Client struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// Connect opens a TCP or TLS 1.3 connection to QorKV and authenticates if Token is provided.
func Connect(opts Options) (*Client, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:6381"
	}
	if opts.Timeout == 0 {
		opts.Timeout = 2 * time.Second
	}
	dialer := &net.Dialer{Timeout: opts.Timeout}
	var (
		conn net.Conn
		err  error
	)
	if opts.TLSConfig != nil {
		conn, err = tls.DialWithDialer(dialer, "tcp", opts.Addr, opts.TLSConfig)
	} else {
		conn, err = dialer.Dial("tcp", opts.Addr)
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c := &Client{
		conn: conn,
		r:    bufio.NewReaderSize(conn, 16*1024),
		w:    bufio.NewWriterSize(conn, 16*1024),
	}
	if opts.Token != "" {
		if err := c.Auth(opts.TenantUser, opts.Token); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *Client) Close() error {
	return c.conn.Close()
}

func (c *Client) Auth(tenantUser, token string) error {
	args := []string{"AUTH", token}
	if tenantUser != "" {
		args = []string{"AUTH", tenantUser, token}
	}
	_, err := c.Do(args...)
	return err
}

func (c *Client) Get(key string) (string, bool, error) {
	v, err := c.Do("GET", key)
	if err != nil {
		return "", false, err
	}
	if v == nil {
		return "", false, nil
	}
	return fmt.Sprint(v), true, nil
}

func (c *Client) Set(key, value string, ttlSeconds int) error {
	args := []string{"SET", key, value}
	if ttlSeconds > 0 {
		args = append(args, "EX", strconv.Itoa(ttlSeconds))
	}
	_, err := c.Do(args...)
	return err
}

func (c *Client) Del(keys ...string) (int64, error) {
	args := append([]string{"DEL"}, keys...)
	v, err := c.Do(args...)
	if err != nil {
		return 0, err
	}
	n, _ := v.(int64)
	return n, nil
}

func (c *Client) EpochBump(scope string) (int64, error) {
	v, err := c.Do("QOR.EPOCH.BUMP", scope)
	if err != nil {
		return 0, err
	}
	n, _ := v.(int64)
	return n, nil
}

func (c *Client) SaveSnapshot() (int64, int64, error) {
	v, err := c.Do("QOR.SAVE")
	if err != nil {
		return 0, 0, err
	}
	arr, ok := v.([]any)
	if !ok || len(arr) < 2 {
		return 0, 0, errors.New("unexpected QOR.SAVE reply")
	}
	keys, _ := arr[0].(int64)
	size, _ := arr[1].(int64)
	return keys, size, nil
}

// QueuePush enqueues a delayed job and returns its monotonic job ID.
func (c *Client) QueuePush(queue, payload string, delaySecs, maxRetries int) (int64, error) {
	args := []string{"QOR.QUEUE.PUSH", queue, payload}
	if delaySecs > 0 {
		args = append(args, "DELAY", strconv.Itoa(delaySecs))
	}
	if maxRetries >= 0 {
		args = append(args, "RETRIES", strconv.Itoa(maxRetries))
	}
	v, err := c.Do(args...)
	if err != nil {
		return 0, err
	}
	id, _ := v.(int64)
	return id, nil
}

// QueueAck acknowledges a leased job.
func (c *Client) QueueAck(queue string, jobID int64) (bool, error) {
	v, err := c.Do("QOR.QUEUE.ACK", queue, strconv.FormatInt(jobID, 10))
	if err != nil {
		return false, err
	}
	n, _ := v.(int64)
	return n == 1, nil
}

// QueueNack negatively acknowledges a job, triggering retry or DLQ routing.
func (c *Client) QueueNack(queue string, jobID int64) (string, error) {
	v, err := c.Do("QOR.QUEUE.NACK", queue, strconv.FormatInt(jobID, 10))
	if err != nil {
		return "", err
	}
	s, _ := v.(string)
	return s, nil
}

// Pipeline sends multiple commands in a single flushed TCP/TLS write.
func (c *Client) Pipeline(commands [][]string) ([]any, error) {
	var buf bytes.Buffer
	for _, cmd := range commands {
		writeResp(&buf, cmd)
	}
	if _, err := c.w.Write(buf.Bytes()); err != nil {
		return nil, err
	}
	if err := c.w.Flush(); err != nil {
		return nil, err
	}
	results := make([]any, 0, len(commands))
	for range commands {
		r, err := c.readReply()
		if err != nil {
			_ = c.Close()
			return results, err
		}
		results = append(results, r)
	}
	return results, nil
}

// Do executes a single RESP command and returns its decoded reply.
func (c *Client) Do(args ...string) (any, error) {
	var buf bytes.Buffer
	writeResp(&buf, args)
	if _, err := c.w.Write(buf.Bytes()); err != nil {
		return nil, err
	}
	if err := c.w.Flush(); err != nil {
		return nil, err
	}
	return c.readReply()
}

func writeResp(buf *bytes.Buffer, args []string) {
	fmt.Fprintf(buf, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(buf, "$%d\r\n%s\r\n", len(a), a)
	}
}

func (c *Client) readReply() (any, error) {
	return c.readReplyMode(false)
}

func (c *Client) readReplyMode(allowInlineError bool) (any, error) {
	line, err := c.r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty RESP reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		if allowInlineError {
			return errors.New(line[1:]), nil
		}
		return nil, errors.New(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		data := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, data); err != nil {
			return nil, err
		}
		return string(data[:n]), nil
	case '*':
		count, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if count < 0 {
			return nil, nil
		}
		out := make([]any, 0, count)
		for i := 0; i < count; i++ {
			item, err := c.readReplyMode(true)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unknown RESP prefix: %q", line[0])
	}
}
