// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"fmt"
	"net"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// classChange is the class whose instance 1 says that the tags or the
// structures of a controller changed. The manual gives it a number and no
// name (1756-PM020H-EN-P, pages 51 to 53).
const classChange cip.Class = 0xAC

// changeRequest is the Get_Attribute_List of the manual: the attributes 1,
// 2, 3, 4 and 10.
var changeRequest = cip.Request{
	Service: cip.ServiceGetAttributeList,
	Path:    cip.ObjectPath(classChange, 1),
	Data:    []byte{5, 0, 1, 0, 2, 0, 3, 0, 4, 0, 10, 0},
}

// ErrNoChangeMark reports a controller that does not tell now whether its
// tags changed: it answered the read of [ChangeMark] with general status
// 0x05. A controller answers that while a project is being downloaded; a
// device that has no such object answers the same, 0x08 or 0x16, so the
// two cannot always be told apart from the answer.
var ErrNoChangeMark = errors.New("logix: no change mark")

// ErrChanged reports that the controller's tags or structures changed, or
// that the session was opened again, since a [Binding] was compared with
// them: what it knows no longer counts. Nothing was written, unless the error
// matches [ErrOutcomeUnknown] too: then the change was seen only after a write
// was sent. Bind again.
// [TagServer.SetAllAt] returns it for the tags of the emulation.
var ErrChanged = errors.New("logix: the controller's tags changed")

// ChangeMark is what a Logix controller tells about changes of its tags and
// structures: the attributes 1, 2, 3, 4 and 10 of class 0xAC, instance 1.
// The manual gives the values no meaning of their own: two marks are only
// equal or different, and a difference means that the tag list and the
// templates have to be read again. It does not identify a project, and a
// mark says nothing about another controller or another connection.
//
// Marks are compared with ==.
type ChangeMark struct {
	Attr1, Attr2         uint16
	Attr3, Attr4, Attr10 uint32
	// Locked is set instead of the values when the controller answered with
	// general status 0x10: it is password locked, and its memory cannot be
	// altered until it is unlocked. Two locked marks are equal, although the
	// controller may have been unlocked, changed and locked again between
	// them: while it stays locked, only the session and the types tell a
	// [Binding] of a change.
	Locked bool
}

// ReadChangeMark reads the controller's [ChangeMark]. It only reads:
// [Client.CheckChanges] compares it with the last one.
func (c *Client) ReadChangeMark(ctx context.Context) (ChangeMark, error) {
	resp, err := c.d.Do(ctx, changeRequest)
	return changeMark(resp, err)
}

// changeMark returns the mark of an answer to changeRequest.
func changeMark(resp cip.Response, err error) (ChangeMark, error) {
	var ce *ethernetip.CIPError
	if errors.As(err, &ce) {
		switch ce.Status {
		case cip.StatusDeviceStateConflict:
			return ChangeMark{Locked: true}, nil
		case cip.StatusPathDestinationUnknown, cip.StatusServiceNotSupported, cip.StatusObjectDoesNotExist:
			return ChangeMark{}, fmt.Errorf("%w: %w", ErrNoChangeMark, err)
		default:
		}
	}
	if err != nil {
		return ChangeMark{}, err
	}
	m, err := decodeChangeMark(resp.Data)
	if err != nil {
		return ChangeMark{}, fmt.Errorf("%w: change mark: %w", ethernetip.ErrProtocol, err)
	}
	return m, nil
}

// decodeChangeMark decodes the Get_Attribute_List reply: each of the five
// attributes exactly once, with success. The attributes 1 and 2 are 16 bits
// and the others 32, in the manual and in the recorded answers.
func decodeChangeMark(b []byte) (ChangeMark, error) {
	var m ChangeMark
	r := cip.NewReader(b)
	if n := r.Uint16(); n != 5 && r.Err() == nil {
		return m, fmt.Errorf("%d attributes of 5", n)
	}
	var seen [11]bool
	for range 5 {
		id, st := r.Uint16(), r.Uint16()
		if r.Err() != nil {
			break
		}
		if st != 0 {
			return m, fmt.Errorf("attribute %d: status 0x%02X", id, st)
		}
		switch id {
		case 1:
			m.Attr1 = r.Uint16()
		case 2:
			m.Attr2 = r.Uint16()
		case 3:
			m.Attr3 = r.Uint32()
		case 4:
			m.Attr4 = r.Uint32()
		case 10:
			m.Attr10 = r.Uint32()
		default:
			return m, fmt.Errorf("attribute %d not requested", id)
		}
		if seen[id] {
			return m, fmt.Errorf("attribute %d twice", id)
		}
		seen[id] = true
	}
	if err := r.Err(); err != nil {
		return ChangeMark{}, err
	}
	return m, nil
}

// CheckChanges reads the controller's [ChangeMark] and reports whether it
// differs from the last one this client read. The first call reports true:
// there is nothing to compare with. When it reports true, or fails with
// [ErrNoChangeMark], the templates and tag lists the client holds are
// dropped and read again when they are needed next.
//
// They are also dropped when the client.Client below opened another session
// (client.WithAutoReconnect), whether or not CheckChanges is called.
func (c *Client) CheckChanges(ctx context.Context) (bool, error) {
	m, err := c.ReadChangeMark(ctx)
	return c.observe(m, err)
}

// observe records an answer of class 0xAC and drops what the client holds
// when it says that the controller changed.
func (c *Client) observe(m ChangeMark, err error) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkSessionLocked()
	switch {
	case errors.Is(err, ErrNoChangeMark):
		c.dropLocked()
		return true, err
	case err != nil:
		return false, err
	case c.mark != nil && *c.mark == m:
		return false, nil
	}
	c.dropLocked()
	c.mark = &m
	return true, nil
}

// Refresh drops the templates and tag lists the client holds, so that they
// are read again, and with them what every [Binding] was compared with.
func (c *Client) Refresh() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropLocked()
}

// dropLocked ends the current generation: what was read in it is dropped,
// and a reply still on its way is not kept. c.mu is held.
func (c *Client) dropLocked() {
	c.gen++
	c.mark = nil
	clear(c.templates)
	clear(c.tagLists)
}

// sessionLink names the session that a doer has. A device may give the next
// session the handle of the last one, so the port of the connection counts
// too.
type sessionLink struct {
	handle uint32
	local  string
}

// checkSessionLocked drops what was read over another session than the one
// the doer has now. c.mu is held.
func (c *Client) checkSessionLocked() {
	s, ok := c.d.(interface{ Session() uint32 })
	if !ok {
		return // a Class 3 connection does not outlive its session
	}
	now := sessionLink{handle: s.Session()}
	if l, ok := c.d.(interface{ LocalAddr() net.Addr }); ok {
		if a := l.LocalAddr(); a != nil {
			now.local = a.String()
		}
	}
	if now != c.session {
		if c.session.handle != 0 {
			c.dropLocked()
		}
		c.session = now
	}
}

// generation returns the generation of what the client holds now.
func (c *Client) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkSessionLocked()
	return c.gen
}
