package tunnel

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455 asks for it, and it protects nothing
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	Normal      = 1000
	GoingAway   = 1001
	BadFrame    = 1002
	NotBinary   = 1003
	Replaced    = 4001
	AccessEnded = 4002
	Renew       = 4003

	continuation = 0x0
	binaryFrame  = 0x2
	closing      = 0x8
	ping         = 0x9
	pong         = 0xa
	last         = 0x80
	maxControl   = 125
	maxWrite     = 32 << 10
	patience     = 5 * time.Second
	magic        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var errFrame = errors.New("tunnel: the other side broke the rules of WebSocket")

type Conn struct {
	rwc    io.ReadWriteCloser
	in     *bufio.Reader
	client bool

	left int64
	key  [4]byte
	at   int
	open bool

	writing sync.Mutex
	said    bool

	mu     sync.Mutex
	code   int
	reason string
	once   sync.Once
	done   chan struct{}
}

func New(rwc io.ReadWriteCloser, in *bufio.Reader, client bool) *Conn {
	if in == nil {
		in = bufio.NewReader(rwc)
	}
	return &Conn{rwc: rwc, in: in, client: client, done: make(chan struct{})}
}

func Key() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

func Accept(key string) string {
	sum := sha1.Sum([]byte(key + magic)) //nolint:gosec // RFC 6455 asks for it, and it protects nothing
	return base64.StdEncoding.EncodeToString(sum[:])
}

func Asks(r *http.Request) (key string, ok bool) {
	key = r.Header.Get("Sec-Websocket-Key")
	raw, err := base64.StdEncoding.DecodeString(key)
	ok = err == nil && len(raw) == 16 && r.ProtoMajor == 1 && r.Header.Get("Sec-Websocket-Version") == "13" && has(r.Header, "Connection", "upgrade") && has(r.Header, "Upgrade", "websocket")
	return key, ok
}

func Opened(h http.Header, key string) bool {
	return has(h, "Connection", "upgrade") && has(h, "Upgrade", "websocket") && h.Get("Sec-Websocket-Accept") == Accept(key)
}

func has(h http.Header, field, want string) bool {
	for _, one := range h.Values(field) {
		for part := range strings.SplitSeq(one, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if err := c.next(); err != nil {
			c.end(0, "")
			return 0, err
		}
	}
	n, err := c.in.Read(p[:min(int64(len(p)), c.left)])
	for i := range n {
		if !c.client {
			p[i] ^= c.key[c.at&3]
			c.at++
		}
	}
	c.left -= int64(n)
	if err != nil {
		c.end(0, "")
	}
	return n, err
}

func (c *Conn) next() error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c.in, head); err != nil {
		return cut(err)
	}
	kind, final, masked, size := head[0]&0xf, head[0]&last != 0, head[1]&last != 0, int64(head[1]&0x7f)
	if head[0]&0x70 != 0 || masked == c.client {
		return c.broken(BadFrame)
	}
	switch size {
	case 126:
		more := make([]byte, 2)
		if _, err := io.ReadFull(c.in, more); err != nil {
			return cut(err)
		}
		size = int64(binary.BigEndian.Uint16(more))
	case 127:
		more := make([]byte, 8)
		if _, err := io.ReadFull(c.in, more); err != nil {
			return cut(err)
		}
		if size = int64(binary.BigEndian.Uint64(more)); size < 0 { //nolint:gosec // G115: a negative length is refused here
			return c.broken(BadFrame)
		}
	}
	if masked {
		if _, err := io.ReadFull(c.in, c.key[:]); err != nil {
			return cut(err)
		}
		c.at = 0
	}
	if kind >= closing {
		return c.control(kind, final, size)
	}
	if kind == continuation && !c.open || kind == binaryFrame && c.open {
		return c.broken(BadFrame)
	}
	if kind != continuation && kind != binaryFrame {
		return c.broken(NotBinary)
	}
	c.open, c.left = !final, size
	return nil
}

func cut(err error) error {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return io.EOF
	}
	return err
}

func (c *Conn) control(kind byte, final bool, size int64) error {
	if !final || size > maxControl {
		return c.broken(BadFrame)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(c.in, body); err != nil {
		return cut(err)
	}
	if !c.client {
		for i := range body {
			body[i] ^= c.key[i&3]
		}
	}
	switch kind {
	case ping:
		return c.frame(pong, body)
	case pong:
		return nil
	case closing:
		code, reason := 0, ""
		if len(body) >= 2 {
			code = int(binary.BigEndian.Uint16(body))
			if reason = string(body[2:]); !utf8.ValidString(reason) {
				reason = ""
			}
		}
		c.end(code, reason)
		_ = c.say(body[:min(len(body), 2)])
		return io.EOF
	}
	return c.broken(BadFrame)
}

func (c *Conn) broken(code int) error {
	_ = c.CloseWith(code, "")
	return errFrame
}

func (c *Conn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		part := p[:min(len(p), maxWrite)]
		if err := c.frame(binaryFrame, part); err != nil {
			return written, err
		}
		written, p = written+len(part), p[len(part):]
	}
	return written, nil
}

func (c *Conn) frame(kind byte, body []byte) error {
	c.writing.Lock()
	defer c.writing.Unlock()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	return c.put(kind, body)
}

func (c *Conn) put(kind byte, body []byte) error {
	out := make([]byte, 0, len(body)+14)
	out = append(out, last|kind)
	bit := byte(0)
	if c.client {
		bit = last
	}
	switch size := uint64(len(body)); {
	case size < 126:
		out = append(out, bit|byte(size))
	case size <= 0xffff:
		out = binary.BigEndian.AppendUint16(append(out, bit|126), uint16(size))
	default:
		out = binary.BigEndian.AppendUint64(append(out, bit|127), size)
	}
	if !c.client {
		_, err := c.rwc.Write(append(out, body...))
		return err
	}
	var key [4]byte
	_, _ = rand.Read(key[:])
	out = append(out, key[:]...)
	for i, b := range body {
		out = append(out, b^key[i&3])
	}
	_, err := c.rwc.Write(out)
	return err
}

func (c *Conn) say(body []byte) error {
	late := time.AfterFunc(patience, func() { _ = c.rwc.Close() })
	defer late.Stop()
	c.writing.Lock()
	defer c.writing.Unlock()
	if !c.said {
		c.said = true
		_ = c.put(closing, body)
	}
	return c.rwc.Close()
}

func (c *Conn) CloseWith(code int, reason string) error {
	c.end(code, reason)
	if code, reason = c.Ended(); code == 0 {
		code = Normal
	}
	return c.say(append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...))
}

func (c *Conn) Close() error { return c.CloseWith(Normal, "") }

func (c *Conn) end(code int, reason string) {
	c.once.Do(func() {
		c.mu.Lock()
		c.code, c.reason = code, reason
		c.mu.Unlock()
		close(c.done)
	})
}

func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) Ended() (code int, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code, c.reason
}

type place struct{}

func (place) Network() string { return "websocket" }
func (place) String() string  { return "websocket" }

func (c *Conn) LocalAddr() net.Addr  { return place{} }
func (c *Conn) RemoteAddr() net.Addr { return place{} }

func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetReadDeadline(t time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetWriteDeadline(t time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}
