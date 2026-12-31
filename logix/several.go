// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"fmt"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
)

// Result is the outcome of one tag of ReadTags and ReadMany.
type Result struct {
	Tag   string
	Value Value
	Err   error
}

// TagRead names a tag to read and how many elements of it.
type TagRead struct {
	Tag   string
	Count int
}

// ReadMany reads one element of each tag: ReadTags with a count of 1.
func (c *Client) ReadMany(ctx context.Context, tags []string) ([]Result, error) {
	reads := make([]TagRead, len(tags))
	for i, t := range tags {
		reads[i] = TagRead{Tag: t, Count: 1}
	}
	return c.ReadTags(ctx, reads)
}

// ReadTags reads several tags, grouped in Multiple Service Packets that fit
// the client's maximum. Each tag has its own outcome in its Result; the
// returned error is for an exchange as a whole, and ends the reading. A
// value that does not fit in the reply with the others is read again alone.
//
// The values are not of one instant: the controller's program runs between
// two packets, and the manual does not promise that it waits within one.
func (c *Client) ReadTags(ctx context.Context, tags []TagRead) ([]Result, error) {
	out := make([]Result, len(tags))
	paths := make([]cip.Path, len(tags))
	b := batch{max: c.maxData}
	flush := func() error {
		reqs, idx := b.take()
		if len(reqs) == 0 {
			return nil
		}
		resps, err := msp(ctx, c.d, reqs)
		if st, ok := ethernetip.StatusOf(err); ok && tooLarge(st) {
			// The replies do not fit in one: a read may be repeated.
			resps = make([]cip.Response, len(reqs))
			for i := range resps {
				resps[i].Status = st
			}
		} else if err != nil {
			return err
		}
		for i, r := range resps {
			k := idx[i]
			if tooLarge(r.Status) {
				out[k].Value, out[k].Err = c.read(ctx, paths[k], tags[k].Count)
				continue
			}
			out[k].Value, out[k].Err = readResult(reqs[i], r, tags[k].Count)
		}
		return nil
	}
	for i, t := range tags {
		out[i].Tag = t.Tag
		path, err := tagPath(t.Tag)
		if err != nil {
			out[i].Err = err
			continue
		}
		cnt, err := elementCount(t.Count)
		if err != nil {
			out[i].Err = err
			continue
		}
		paths[i] = path
		req := cip.Request{Service: cip.ServiceReadTag, Path: path, Data: cip.AppendUint16(nil, cnt)}
		n, err := encodedSize(req)
		if err != nil {
			out[i].Err = err
			continue
		}
		if !b.fits(n) {
			if err := flush(); err != nil {
				return out, err
			}
		}
		b.add(req, i, n)
	}
	return out, flush()
}

// tooLarge reports the statuses of a reply that did not fit.
func tooLarge(st cip.GeneralStatus) bool {
	return st == cip.StatusPartialTransfer || st == cip.StatusReplyDataTooLarge
}

// readResult decodes the answer to one Read Tag of a packet.
func readResult(req cip.Request, r cip.Response, count int) (Value, error) {
	if err := client.ResponseError(req, r); err != nil {
		return Value{}, err
	}
	v, data, err := decodeRead(r.Data)
	if err != nil {
		return Value{}, err
	}
	v.Count, v.Data = count, data
	if n := v.ElemSize(); !v.IsStruct() && n > 0 && len(data) != n*count {
		return v, fmt.Errorf("%w: %d octets for %d elements of %s", ethernetip.ErrProtocol, len(data), count, v.Type)
	}
	return v, nil
}

// batch collects the requests of one Multiple Service Packet.
type batch struct {
	max, size int
	reqs      []cip.Request
	idx       []int
}

// fits reports whether a request of n octets fits with those collected; the
// first one always does.
func (b *batch) fits(n int) bool { return len(b.reqs) == 0 || 2+b.size+2+n <= b.max }

func (b *batch) add(req cip.Request, i, n int) {
	b.reqs, b.idx, b.size = append(b.reqs, req), append(b.idx, i), b.size+2+n
}

func (b *batch) take() ([]cip.Request, []int) {
	reqs, idx := b.reqs, b.idx
	b.reqs, b.idx, b.size = nil, nil, 0
	return reqs, idx
}

func encodedSize(req cip.Request) (int, error) {
	enc, err := req.Encode()
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	return len(enc), nil
}

// ErrOutcomeUnknown reports a write that was sent and of which the client
// cannot tell whether, or how far, it took effect: no answer came, a part of
// it was taken, or the controller changed around it. It is not sent again;
// read the tag before deciding.
var ErrOutcomeUnknown = errors.New("logix: outcome of the write unknown")

// Outcome is what is known of a write.
type Outcome uint8

// The outcomes of a write.
const (
	// OutcomeNotSent: nothing was sent, and the tag is as it was.
	OutcomeNotSent Outcome = iota
	// OutcomeWritten: the controller answered with success.
	OutcomeWritten
	// OutcomeRefused: the controller answered with an error; it did not take
	// the write.
	OutcomeRefused
	// OutcomeUnknown: see ErrOutcomeUnknown.
	OutcomeUnknown
)

// String returns a short name of the outcome.
func (o Outcome) String() string {
	switch o {
	case OutcomeWritten:
		return "written"
	case OutcomeRefused:
		return "refused"
	case OutcomeUnknown:
		return "unknown"
	default:
		return "not sent"
	}
}

// OutcomeOf returns what the error of Write, WriteBit or a [Binding]'s Write
// says about the write. An error it cannot place is OutcomeUnknown.
func OutcomeOf(err error) Outcome {
	var ce *ethernetip.CIPError
	switch {
	case err == nil:
		return OutcomeWritten
	case errors.Is(err, ErrOutcomeUnknown):
		return OutcomeUnknown
	case errors.Is(err, ErrChanged), errors.Is(err, ErrNoChangeMark), errors.Is(err, ErrAccess), errors.Is(err, ErrType), errors.Is(err, ErrMismatch),
		errors.Is(err, errNotReached), errors.Is(err, ethernetip.ErrInvalidOption), errors.Is(err, ethernetip.ErrNotConnected),
		errors.Is(err, ethernetip.ErrConnectFailed), errors.Is(err, ethernetip.ErrRefused):
		return OutcomeNotSent
	case errors.As(err, &ce):
		switch ce.Status {
		case cip.StatusConnectionFailure, cip.StatusConnectionLost, cip.StatusInvalidReply:
			// Said by a device on the way, which may have passed the request
			// on (an unconnected request that timed out is 0x01/0x0204).
			return OutcomeUnknown
		case cip.StatusPartialTransfer, cip.StatusReplyDataTooLarge, cip.StatusRoutingResponseTooLarge:
			// The request was carried out and its answer did not fit.
			return OutcomeUnknown
		default:
			return OutcomeRefused
		}
	default:
		return OutcomeUnknown
	}
}

// unreached reports whether err says that there is no session to send on:
// the writes that follow would only fail the same way.
func unreached(err error) bool {
	var ce *ethernetip.CIPError
	return !errors.As(err, &ce) && (errors.Is(err, ethernetip.ErrNotConnected) ||
		errors.Is(err, ethernetip.ErrConnectFailed) || errors.Is(err, ethernetip.ErrRefused))
}

// TagWrite names a tag and the value to write to it.
type TagWrite struct {
	Tag   string
	Value Value
}

// WriteResult is the outcome of one tag of WriteTags. Err is nil exactly
// when Outcome is OutcomeWritten.
type WriteResult struct {
	Tag     string
	Outcome Outcome
	Err     error
}

// errNotReached is the error of the writes after the one that ended
// WriteTags.
var errNotReached = errors.New("logix: not sent: an earlier exchange failed")

// WriteTags writes several tags in the order given, grouped in Multiple
// Service Packets that fit the client's maximum; a value beyond it is
// written alone, in fragments. Each tag has its own outcome: one that is
// refused does not hold back the others, and a write is never sent twice.
// The returned error is for an exchange as a whole and ends the writing: the
// tags of that packet have the outcome it leaves them, usually
// OutcomeUnknown, and those after it are OutcomeNotSent.
//
// It is not a transaction: the controller may take some and refuse others,
// and its program runs between two packets.
func (c *Client) WriteTags(ctx context.Context, tags []TagWrite) ([]WriteResult, error) {
	out := make([]WriteResult, len(tags))
	b := batch{max: c.maxData}
	set := func(i int, err error) {
		out[i].Outcome, out[i].Err = OutcomeOf(err), err
		if out[i].Outcome == OutcomeUnknown && !errors.Is(err, ErrOutcomeUnknown) {
			out[i].Err = fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		}
	}
	flush := func() error {
		reqs, idx := b.take()
		if len(reqs) == 0 {
			return nil
		}
		resps, err := msp(ctx, c.d, reqs)
		for i, k := range idx {
			if err != nil {
				set(k, err)
				continue
			}
			set(k, client.ResponseError(reqs[i], resps[i]))
		}
		return err
	}
	for i, t := range tags {
		out[i] = WriteResult{Tag: t.Tag, Err: errNotReached}
	}
	for i, t := range tags {
		path, err := tagPath(t.Tag)
		if err != nil {
			set(i, err)
			continue
		}
		req, err := writeRequest(path, t.Value)
		if err != nil {
			set(i, err)
			continue
		}
		n, err := encodedSize(req)
		if err != nil {
			set(i, err)
			continue
		}
		if len(t.Value.Data) > c.maxData {
			// Too large for a packet: in its turn, alone and in fragments.
			if err := flush(); err != nil {
				return out, err
			}
			err := c.write(ctx, path, t.Value)
			set(i, err)
			if out[i].Outcome == OutcomeUnknown || unreached(err) {
				return out, err
			}
			continue
		}
		if !b.fits(n) {
			if err := flush(); err != nil {
				return out, err
			}
		}
		b.add(req, i, n)
	}
	return out, flush()
}

// Round is one round of [Client.Poll].
type Round struct {
	// Time is when the round began.
	Time time.Time
	// Results are the outcomes of the tags, in their order; Err is the error
	// of the round as a whole, as ReadTags returns them.
	Results []Result
	Err     error
	// Missed is how many rounds were left out since the last one, because it
	// or the function took longer than the interval.
	Missed int
}

// Poll reads the tags at once and then every interval, and calls f with each
// round, until ctx ends or f returns an error, which it returns. A round
// that failed is reported and the next one is tried: f decides.
//
// It is polling: a value that changed and changed back between two rounds is
// not seen, and nothing is sent by the controller on its own. Rounds do not
// overlap; f runs on the caller's goroutine.
func (c *Client) Poll(ctx context.Context, interval time.Duration, tags []TagRead, f func(Round) error) error {
	if interval <= 0 || len(tags) == 0 || f == nil {
		return fmt.Errorf("%w: poll of %d tags every %v", ethernetip.ErrInvalidOption, len(tags), interval)
	}
	t := time.NewTimer(0)
	defer t.Stop()
	next, missed := time.Now(), 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r := Round{Time: time.Now(), Missed: missed}
		r.Results, r.Err = c.ReadTags(ctx, tags)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f(r); err != nil {
			return err
		}
		// The next multiple of the interval that is still to come.
		next, missed = next.Add(interval), 0
		if late := time.Since(next); late > 0 {
			n := (late + interval - 1) / interval
			next, missed = next.Add(n*interval), int(n)
		}
		t.Reset(time.Until(next))
	}
}
