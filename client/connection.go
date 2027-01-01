// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/closewait"
)

// NewTriad returns a connection triad for a new connection: a fresh
// connection serial number and the client's originator vendor ID and
// serial number.
func (c *Client) NewTriad() cip.Triad {
	return cip.Triad{Serial: c.nextSerial(), VendorID: c.opts.vendorID, OriginatorSerial: c.opts.origSerial}
}

// NewConnectionID returns a random connection ID for the originator's side
// of a connection.
func NewConnectionID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint32(b[:]) | 1
}

// ForwardOpen sends a Forward_Open (or, with fo.Large, a
// Large_Forward_Open) to the target's Connection Manager. The client's
// route, if any, is prefixed to the connection path. items are added to the
// request's common packet format (a Sockaddr Info T->O item tells the target
// where to send I/O data); the reply's other items (Sockaddr Info) are
// returned with the reply.
//
// A refusal is a *ethernetip.CIPError with general status 0x01 and the
// Connection Manager's extended status (cip.ConnectionStatus).
func (c *Client) ForwardOpen(ctx context.Context, fo cip.ForwardOpen, items ...encap.Item) (cip.ForwardOpenReply, []encap.Item, error) {
	return c.forwardOpen(ctx, fo, items, nil)
}

// forwardOpen is ForwardOpen; on is do's.
func (c *Client) forwardOpen(ctx context.Context, fo cip.ForwardOpen, items []encap.Item, on **session) (cip.ForwardOpenReply, []encap.Item, error) {
	if len(c.opts.route) > 0 {
		fo.Path = append(append(cip.Path{}, c.opts.route...), fo.Path...)
	}
	if fo.PriorityTick == 0 && fo.TimeoutTicks == 0 {
		fo.PriorityTick, fo.TimeoutTicks = cip.Ticks(c.opts.timeout)
	}
	data, err := fo.Encode()
	if err != nil {
		return cip.ForwardOpenReply{}, nil, fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	req := cip.Request{Service: fo.Service(), Path: cip.ConnectionManagerPath(), Data: data}
	resp, rItems, err := c.do(ctx, req, items, nil, on)
	if err != nil {
		return cip.ForwardOpenReply{}, rItems, err
	}
	reply, err := cip.DecodeForwardOpenReply(resp.Data)
	if err != nil {
		return reply, rItems, c.protocolError(c.Session(), 0, "Forward_Open reply", err)
	}
	if reply.Triad != fo.Triad {
		return reply, rItems, fmt.Errorf("%w: Forward_Open reply for %s, requested %s", ethernetip.ErrProtocol, reply.Triad, fo.Triad)
	}
	var other []encap.Item
	for _, it := range rItems {
		if it.Type != encap.ItemNullAddress && it.Type != encap.ItemUnconnectedData {
			other = append(other, it)
		}
	}
	return reply, other, nil
}

// ForwardClose closes a connection with Forward_Close. The client's route,
// if any, is prefixed to the connection path. A successful reply must decode
// and name the connection, or the error is ethernetip.ErrProtocol. One reply
// that does not decode is taken: see echoesForwardClose.
func (c *Client) ForwardClose(ctx context.Context, fc cip.ForwardClose) error {
	if len(c.opts.route) > 0 {
		fc.Path = append(append(cip.Path{}, c.opts.route...), fc.Path...)
	}
	if fc.PriorityTick == 0 && fc.TimeoutTicks == 0 {
		fc.PriorityTick, fc.TimeoutTicks = cip.Ticks(c.opts.timeout)
	}
	data, err := fc.Encode()
	if err != nil {
		return fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	resp, _, err := c.do(ctx, cip.Request{Service: cip.ServiceForwardClose, Path: cip.ConnectionManagerPath(), Data: data}, nil, nil, nil)
	if err != nil {
		return err
	}
	reply, err := cip.DecodeForwardCloseReply(resp.Data)
	if err != nil {
		if echoesForwardClose(data, resp.Data) {
			return nil
		}
		return c.protocolError(c.Session(), 0, "Forward_Close reply", err)
	}
	if reply.Triad != fc.Triad {
		return fmt.Errorf("%w: Forward_Close reply for %s, requested %s", ethernetip.ErrProtocol, reply.Triad, fc.Triad)
	}
	return nil
}

// echoesForwardClose reports whether reply, the data of a successful
// Forward_Close response, is what a recorded Logix controller sends
// (testdata/captures/README.md): the triad of the request, then the size of
// the request's connection path and a reserved zero where the size of the
// application reply belongs, and no application reply. The connection is
// closed. Nothing else that does not decode is taken.
func echoesForwardClose(req, reply []byte) bool {
	// The request: priority and ticks (2), triad (8), path size, reserved.
	return len(req) >= 12 && len(reply) == 10 &&
		bytes.Equal(reply[:8], req[2:10]) && reply[8] == req[10] && reply[9] == 0
}

// ConnectionOptions configures a connected (Class 3) explicit messaging
// connection.
type ConnectionOptions struct {
	// Timeout is how long the target keeps the connection without a
	// request: it times out after RPI × 4 << multiplier, which the client
	// derives from it. Zero means 60 seconds.
	Timeout time.Duration
	// Size is the connection size in octets, the largest request and
	// reply. Zero means 500, or 4000 with Large.
	Size uint16
	// Large opens the connection with Large_Forward_Open, for sizes above
	// 511 octets.
	Large bool
	// Path is the application path of the connection; nil means the
	// Message Router (@2/1).
	Path cip.Path
	// NegotiateSize lets the target settle the size and the service when
	// it refuses the first Forward_Open:
	//   - a Large_Forward_Open refused as not supported (general status
	//     0x08) is sent again as a Forward_Open, of at most 511 octets;
	//   - a refusal with extended status 0x0109 (invalid connection
	//     size), 0x0127 (invalid O->T size) or 0x0128 (invalid T->O size)
	//     names, in its additional status, the largest size the target
	//     accepts: of both directions, of O->T, of T->O. The connection,
	//     the same size both ways, is asked again with the largest size
	//     within every limit named so far, when that is smaller than the
	//     size refused and still carries a Class 3 message.
	// Each attempt has a new connection triad and ID; the size only goes
	// down and the service only from Large_Forward_Open to Forward_Open,
	// so none is tried twice, and at most MaxOpenAttempts Forward_Opens
	// are sent. Any other refusal, or the last one, is returned as before.
	// Conn.Options reports the size and service the connection opened
	// with. Off by default: then the first refusal is returned.
	NegotiateSize bool
}

// MaxOpenAttempts is the most Forward_Opens OpenConnection sends with
// ConnectionOptions.NegotiateSize.
const MaxOpenAttempts = 4

// maxPlainSize is the largest size a Forward_Open (not Large) carries: its
// connection parameters hold the size in 9 bits.
const maxPlainSize = 0x1FF

// minClass3Size is the smallest connection that carries a Class 3
// message both ways: the sequence count and a reply header.
const minClass3Size = 2 + 4

// seqSize is the sequence count that precedes every Class 3 message,
// part of the connection size.
const seqSize = 2

// Conn is a connected (Class 3) explicit messaging connection. Requests
// are sent with SendUnitData, one at a time, in the order they are made.
// A Conn is safe for concurrent use. It ends with Close and with the
// session it was opened in: a Conn is not opened again on the client's next
// session. A target that timed the connection out for inactivity does not
// say so: requests on it then get no answer (ErrTimeout), and the
// application opens another.
type Conn struct {
	c    *Client
	s    *session
	info ethernetip.ConnectionInfo
	opts ConnectionOptions

	turn chan struct{} // one request at a time

	mu      sync.Mutex
	seq     uint16
	pending chan reply
	err     error
	// closing is set by the first Close; closeDone is closed when it
	// returns.
	closing   bool
	closeDone chan struct{}
	// done is closed when the connection has ended.
	done    chan struct{}
	endOnce sync.Once
}

// OpenConnection opens a Class 3 connection to the target's Message
// Router (or opts.Path) with Forward_Open.
func (c *Client) OpenConnection(ctx context.Context, opts ConnectionOptions) (*Conn, error) {
	if opts.Timeout == 0 {
		opts.Timeout = time.Minute
	}
	if opts.Timeout < 0 {
		return nil, fmt.Errorf("%w: timeout %v", ethernetip.ErrInvalidOption, opts.Timeout)
	}
	if opts.Size == 0 {
		opts.Size = 500
		if opts.Large {
			opts.Size = 4000
		}
	}
	if opts.Path == nil {
		opts.Path = cip.MessageRouterPath()
	}
	mult, rpi := classThreeTiming(opts.Timeout)
	var (
		fo    cip.ForwardOpen
		reply cip.ForwardOpenReply
		neg   negotiation
		s     *session // the one the connection is opened in, and belongs to
	)
	for attempt := 1; ; attempt++ {
		params := cip.NetworkParams{Type: cip.ConnectionPointToPoint, Priority: cip.PriorityLow, Variable: true, Size: opts.Size}
		fo = cip.ForwardOpen{
			Large:             opts.Large,
			TOConnID:          NewConnectionID(),
			Triad:             c.NewTriad(),
			TimeoutMultiplier: mult,
			OTRPI:             rpi,
			OTParams:          params,
			TORPI:             rpi,
			TOParams:          params,
			Transport:         cip.TransportClass3Server,
			Path:              opts.Path,
		}
		var err error
		reply, _, err = c.forwardOpen(ctx, fo, nil, &s)
		if err == nil {
			break
		}
		if !opts.NegotiateSize || attempt >= MaxOpenAttempts {
			return nil, err
		}
		next, ok := neg.next(opts, err)
		if !ok {
			return nil, err
		}
		c.log.Info("Forward_Open refused, trying again", "error", err, "size", next.Size, "large", next.Large, "attempt", attempt+1)
		opts = next
	}
	triad := fo.Triad
	cn := &Conn{
		c: c,
		s: s,
		info: ethernetip.ConnectionInfo{
			Class: 3, OTConnID: reply.OTConnID, TOConnID: reply.TOConnID,
			Serial: triad.Serial, VendorID: triad.VendorID, OriginatorSerial: triad.OriginatorSerial,
			OTRPI: time.Duration(reply.OTAPI) * time.Microsecond, TORPI: time.Duration(reply.TOAPI) * time.Microsecond,
			Path: fo.Path,
		},
		opts:      opts,
		turn:      make(chan struct{}, 1),
		closeDone: make(chan struct{}),
		done:      make(chan struct{}),
	}
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return nil, err
	}
	// Replies are recognised by either ID: some targets (cpppo) answer with
	// the O->T ID.
	s.conns[reply.TOConnID] = cn
	s.conns[reply.OTConnID] = cn
	s.mu.Unlock()
	c.log.Info("connection opened", "class", 3, "ot", reply.OTConnID, "to", reply.TOConnID)
	return cn, nil
}

// negotiation is what OpenConnection has learnt with NegotiateSize.
type negotiation struct {
	otMax, toMax uint16 // the largest sizes it named; 0: none
}

// next returns the options to try after the refusal err of a Forward_Open
// sent with opts, and false when there is nothing (else) to try.
func (n *negotiation) next(opts ConnectionOptions, err error) (ConnectionOptions, bool) {
	var ce *ethernetip.CIPError
	if !errors.As(err, &ce) {
		return opts, false
	}
	switch {
	case ce.Status == cip.StatusServiceNotSupported && opts.Large:
		opts.Large = false
		opts.Size = min(opts.Size, maxPlainSize)
	case ce.Status == cip.StatusConnectionFailure && len(ce.Extended) >= 2:
		limit := ce.Extended[1]
		switch cip.ConnectionStatus(ce.Extended[0]) {
		case cip.ConnStatusInvalidSize:
			n.otMax, n.toMax = lower(n.otMax, limit), lower(n.toMax, limit)
		case cip.ConnStatusInvalidOTSize:
			n.otMax = lower(n.otMax, limit)
		case cip.ConnStatusInvalidTOSize:
			n.toMax = lower(n.toMax, limit)
		default:
			return opts, false
		}
		size := lower(lower(opts.Size, n.otMax), n.toMax)
		if size >= opts.Size || size < minClass3Size {
			return opts, false
		}
		opts.Size = size
	default:
		return opts, false
	}
	return opts, true
}

// lower returns the smaller of two limits, where 0 is no limit.
func lower(a, b uint16) uint16 {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// classThreeTiming returns the timeout multiplier and the RPI in
// microseconds that make the target time a connection out after about d.
func classThreeTiming(d time.Duration) (uint8, uint32) {
	for mult := uint8(0); mult <= 7; mult++ {
		rpi := d / time.Duration(4<<mult)
		if rpi <= 10*time.Second {
			return mult, microseconds(rpi)
		}
	}
	// The RPI is a 32-bit count of microseconds: longer timeouts are
	// clamped to the largest (about 610 hours).
	return 7, microseconds(d / 512)
}

// microseconds returns d as the 32-bit count of microseconds of an RPI,
// clamped to 0 and to the largest the field holds.
func microseconds(d time.Duration) uint32 {
	us := int64(d / time.Microsecond)
	if us < 0 {
		return 0
	}
	if us > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(us)
}

// Info returns the connection's IDs, triad and intervals.
func (cn *Conn) Info() ethernetip.ConnectionInfo { return cn.info }

// Options returns the options the connection was opened with: the
// defaults filled in, and with NegotiateSize the size and service the
// target accepted.
func (cn *Conn) Options() ConnectionOptions {
	o := cn.opts
	o.Path = append(cip.Path(nil), o.Path...)
	return o
}

// Do sends a request over the connection and returns the response. A
// response whose status is not success is returned with a
// *ethernetip.CIPError.
func (cn *Conn) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if err := cn.c.permitted(encap.CommandSendUnitData, req, cn.info.OTConnID); err != nil {
		return cip.Response{}, err
	}
	start := time.Now()
	cn.c.reportRequest(req.Service)
	resp, err := cn.do(ctx, req)
	cn.c.reportDone(req.Service, start, err)
	return resp, err
}

func (cn *Conn) do(ctx context.Context, req cip.Request) (cip.Response, error) {
	ctx, cancel := cn.c.deadline(ctx)
	defer cancel()
	select {
	case cn.turn <- struct{}{}:
	case <-ctx.Done():
		return cip.Response{}, ctxErr(ctx)
	}
	defer func() { <-cn.turn }()
	msg, err := req.Encode()
	if err != nil {
		return cip.Response{}, fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	// The connection size counts the sequence count too.
	if limit := int(cn.opts.Size) - seqSize; len(msg) > limit {
		return cip.Response{}, fmt.Errorf("%w: a request of %d octets on a connection of %d (at most %d after the sequence count)",
			ethernetip.ErrInvalidOption, len(msg), cn.opts.Size, limit)
	}
	if ctx.Err() != nil {
		// Expired while waiting for a turn: nothing was sent.
		return cip.Response{}, ctxErr(ctx)
	}
	cn.mu.Lock()
	if cn.err != nil {
		err := cn.err
		cn.mu.Unlock()
		return cip.Response{}, err
	}
	// Sequence counts start at 1: some targets (OpENer) take a first
	// request with 0 for a repeat.
	cn.seq++
	if cn.seq == 0 {
		cn.seq = 1
	}
	seq := cn.seq
	ch := make(chan reply, 1)
	cn.pending = ch
	cn.mu.Unlock()

	payload := binary.LittleEndian.AppendUint16(make([]byte, 0, 2+len(msg)), seq)
	payload = append(payload, msg...)
	data, err := encap.RRData{Items: []encap.Item{
		encap.ConnectedAddress(cn.info.OTConnID),
		{Type: encap.ItemConnectedData, Data: payload},
	}}.Encode()
	if err != nil {
		return cip.Response{}, fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	if err := cn.s.lock(ctx, true); err != nil {
		// Nothing was sent.
		cn.mu.Lock()
		if cn.pending == ch {
			cn.pending = nil
		}
		cn.mu.Unlock()
		return cip.Response{}, err
	}
	if err := cn.s.send(encap.Packet{Header: encap.Header{Command: encap.CommandSendUnitData, Session: cn.s.handle}, Data: data}); err != nil {
		werr := fmt.Errorf("%w: write: %w", ethernetip.ErrConnectionLost, err)
		cn.s.close(werr)
		// The session's end fails the request, or Close did, unless the
		// target had answered it before all of it was written; the context
		// bounds the wait in any case.
		select {
		case r := <-ch:
			return cn.response(req, r)
		case <-ctx.Done():
			cn.mu.Lock()
			if cn.pending == ch {
				cn.pending = nil
			}
			cn.mu.Unlock()
			return cip.Response{}, werr
		}
	}
	var r reply
	select {
	case r = <-ch:
	case <-ctx.Done():
		cn.mu.Lock()
		if cn.pending == ch {
			cn.pending = nil
		}
		cn.mu.Unlock()
		return cip.Response{}, ctxErr(ctx)
	}
	return cn.response(req, r)
}

// response returns the CIP response of r, the reply to req.
func (cn *Conn) response(req cip.Request, r reply) (cip.Response, error) {
	if r.err != nil {
		return cip.Response{}, r.err
	}
	resp, err := cip.DecodeResponse(r.pkt.Data)
	if err != nil {
		return cip.Response{}, cn.c.protocolError(cn.s.handle, cn.info.OTConnID, "SendUnitData reply", err)
	}
	resp, _, err = checkResponse(req, resp, false, nil)
	return resp, err
}

// dispatchConnected delivers a SendUnitData reply to its connection. The
// packet's data is replaced by the CIP response.
func (s *session) dispatchConnected(pkt encap.Packet) {
	rr, err := encap.DecodeRRData(pkt.Data)
	var id uint32
	var data []byte
	if err == nil {
		addr, ok1 := encap.Find(rr.Items, encap.ItemConnectedAddress)
		it, ok2 := encap.Find(rr.Items, encap.ItemConnectedData)
		switch {
		case !ok1 || !ok2:
			err = errors.New("connected address or data item missing")
		case len(it.Data) < 2:
			err = errors.New("connected data item without a sequence count")
		default:
			id, err = encap.DecodeConnectedAddress(addr)
			data = it.Data
		}
	}
	if err != nil {
		s.c.drops.add(dropMalformed, s.remote, err, s.handle)
		return
	}
	seq := binary.LittleEndian.Uint16(data)
	s.mu.Lock()
	cn := s.conns[id]
	s.mu.Unlock()
	if cn == nil {
		s.c.drops.add(dropUnknownConnection, s.remote, nil, s.handle)
		return
	}
	cn.mu.Lock()
	ch := cn.pending
	if ch == nil || seq != cn.seq {
		cn.mu.Unlock()
		s.c.drops.add(dropUnmatched, s.remote, nil, s.handle)
		return
	}
	cn.pending = nil
	cn.mu.Unlock()
	pkt.Data = append([]byte(nil), data[2:]...)
	ch <- reply{pkt: pkt}
}

// lost ends the connection with the session's error.
func (cn *Conn) lost(err error) {
	cn.mu.Lock()
	if cn.err == nil {
		cn.err = err
	}
	ch := cn.pending
	cn.pending = nil
	closing := cn.closing
	cn.mu.Unlock()
	if ch != nil {
		ch <- reply{err: err}
	}
	if !closing { // Shutdown, in progress, ends it
		cn.ended()
	}
}

// Done returns a channel that is closed when the connection has ended: when
// its session ended, or when the first Close or Shutdown returned. Unlike a
// [Client], which outlives its sessions, a Conn that ended stays ended. The
// loss of the session is what tells of a target that is gone; a target that
// drops only this connection is noticed by the next request.
func (cn *Conn) Done() <-chan struct{} { return cn.done }

// Err returns why the connection ended, as a request on it would report it:
// nil until Done is closed, then ethernetip.ErrClosed after Close or Shutdown,
// or the error of the session that ended.
func (cn *Conn) Err() error {
	select {
	case <-cn.done:
	default:
		return nil
	}
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.err
}

// Close closes the connection as Shutdown does, within the client's
// WithCloseTimeout (5 s by default).
func (cn *Conn) Close() error { return cn.Shutdown(context.Background()) }

// Shutdown closes the connection with Forward_Close, within ctx and the
// client's WithCloseTimeout (5 s by default), whichever ends first. A request
// in flight fails with ErrClosed, and so does every later one. The connection
// is unusable afterwards even when Forward_Close fails (the target then times
// it out), and Shutdown returns that error. It returns nil, and sends nothing,
// when the connection had ended with its session. A Conn has no goroutines:
// there are none to abandon.
//
// Close and Shutdown are safe to call more than once and from multiple
// goroutines. A later call waits for the first to return, within its own bound,
// and then returns nil; past it, it returns an error that matches
// ethernetip.ErrClosed and the error of the bound. Called from application
// code that the library runs, a later call returns nil at once.
func (cn *Conn) Shutdown(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, cn.c.opts.closeTimeout)
	defer cancel()
	cn.mu.Lock()
	if cn.closing {
		cn.mu.Unlock()
		if err := closewait.Wait(ctx, cn.closeDone, appframe.Inside()); err != nil {
			return fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return nil
	}
	cn.closing = true
	defer close(cn.closeDone)
	defer cn.ended()
	lost := cn.err != nil
	var ch chan reply
	if !lost {
		cn.err = ethernetip.ErrClosed
		// The request in flight fails now: its reply would no longer
		// find the connection.
		ch, cn.pending = cn.pending, nil
	}
	cn.mu.Unlock()
	if ch != nil {
		ch <- reply{err: ethernetip.ErrClosed}
	}
	if lost {
		// Ended with the session: nothing to send, and closing it is not an
		// error.
		return nil //nolint:nilerr // the connection's error is not Shutdown's
	}
	cn.s.mu.Lock()
	delete(cn.s.conns, cn.info.OTConnID)
	delete(cn.s.conns, cn.info.TOConnID)
	cn.s.mu.Unlock()
	return cn.c.ForwardClose(ctx, cip.ForwardClose{
		Triad: cip.Triad{Serial: cn.info.Serial, VendorID: cn.info.VendorID, OriginatorSerial: cn.info.OriginatorSerial},
		Path:  cn.info.Path,
	})
}

// ended closes Done, once.
func (cn *Conn) ended() { cn.endOnce.Do(func() { close(cn.done) }) }

// GetAttributeSingle reads one attribute over the connection.
func (cn *Conn) GetAttributeSingle(ctx context.Context, class cip.Class, instance uint32, attribute uint16) ([]byte, error) {
	return getAttributeSingle(ctx, cn, class, instance, attribute)
}

// SetAttributeSingle writes one attribute over the connection.
func (cn *Conn) SetAttributeSingle(ctx context.Context, class cip.Class, instance uint32, attribute uint16, value []byte) error {
	return setAttributeSingle(ctx, cn, class, instance, attribute, value)
}

// GetAttributesAll reads the attributes of an instance over the
// connection.
func (cn *Conn) GetAttributesAll(ctx context.Context, class cip.Class, instance uint32) ([]byte, error) {
	return getAttributesAll(ctx, cn, class, instance)
}

// Identity reads the Identity object over the connection.
func (cn *Conn) Identity(ctx context.Context) (cip.Identity, error) { return identity(ctx, cn) }

// MultipleService sends a Multiple Service Packet over the connection.
func (cn *Conn) MultipleService(ctx context.Context, reqs []cip.Request) ([]cip.Response, error) {
	return multipleService(ctx, cn, reqs)
}
