// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"sync"

	"github.com/otfabric/go-ethernetip/internal/latest"
)

// DropStats counts the packets the session's reader dropped, over the life
// of the client. Their reports (Metrics.OnDecodeError and a log entry per
// reason) are made off the reader and coalesced: see [Client.Drops].
type DropStats struct {
	// ForeignSession counts packets with another session's handle.
	ForeignSession uint64
	// Malformed counts SendUnitData packets that could not be decoded.
	Malformed uint64
	// UnknownConnection counts SendUnitData packets for a connection the
	// session does not have.
	UnknownConnection uint64
	// Unmatched counts replies without a pending request, such as a reply
	// that arrived after its request timed out.
	Unmatched uint64
	// ReportsCoalesced counts the drops not reported on their own because
	// one report covered them with others of the same reason.
	ReportsCoalesced uint64
	// ReportsDropped counts the packets read that were not reported to
	// Metrics.OnPacketReceived: because 1024 waited for the hook, or
	// because the client closed first.
	ReportsDropped uint64
	// TLSSessionsDropped counts the TLS sessions not handed to the
	// ClientSessionCache's Put (WithTLS): because 16 waited for it, or
	// because the client closed first.
	TLSSessionsDropped uint64
}

// Reasons of a dropped packet, in the order of the counters of dropReports.
const (
	dropForeignSession = iota
	dropMalformed
	dropUnknownConnection
	dropUnmatched
	dropReasons
)

// dropMessages are the log entries of the reasons.
var dropMessages = [dropReasons]string{
	"packets of another session dropped",
	"malformed SendUnitData dropped",
	"SendUnitData for an unknown connection dropped",
	"replies without a pending request dropped",
}

// dropReports reports the packets the session's reader drops off the reader
// (engineering policy 1.8): the reader counts the drop per reason, keeps
// the latest remote address and error, and signals a lane
// (internal/latest), which does not block. The lane's goroutine logs one
// entry per reason with the drops since its previous delivery, and calls
// Metrics.OnDecodeError once for malformed packets among them, with the
// latest error. A peer therefore chooses neither how often the
// application's logger and metrics run nor whether they delay the
// session's replies.
type dropReports struct {
	c    *Client
	lane *latest.Lane
	lw   *laneWorker

	mu        sync.Mutex
	total     [dropReasons]uint64
	pending   [dropReasons]uint64
	remote    [dropReasons]net.Addr
	session   [dropReasons]uint32
	lastErr   error
	coalesced uint64
}

func newDropReports(c *Client) *dropReports {
	r := &dropReports{c: c, lw: newLaneWorker(c)}
	r.lane = latest.New(r.deliver)
	return r
}

// add counts a drop for reason from remote on session, with err for a
// malformed packet, and signals the lane.
func (r *dropReports) add(reason int, remote net.Addr, err error, session uint32) {
	r.mu.Lock()
	r.total[reason]++
	if r.pending[reason] > 0 {
		// The report that waits covers this drop too.
		r.coalesced++
	}
	r.pending[reason]++
	r.remote[reason] = remote
	r.session[reason] = session
	if err != nil {
		r.lastErr = err
	}
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it takes the drops counted so far and reports
// each reason among them once, as application code of the lane's worker.
func (r *dropReports) deliver() {
	if !r.lw.begin() {
		return
	}
	defer r.lw.end()
	r.mu.Lock()
	pending, remote, session, lastErr := r.pending, r.remote, r.session, r.lastErr
	r.pending = [dropReasons]uint64{}
	r.mu.Unlock()
	for i, n := range pending {
		if n == 0 {
			continue
		}
		valid := r.lw.w.App(func() {
			if i == dropForeignSession || i == dropMalformed {
				r.c.log.Warn(dropMessages[i], "count", n, "remote", remote[i])
			} else {
				r.c.log.Debug(dropMessages[i], "count", n, "remote", remote[i])
			}
			if m := r.c.opts.metrics; m != nil && i == dropMalformed {
				from := remote[i]
				r.c.call("Metrics.OnDecodeError", func() { m.OnDecodeError(from, lastErr) })
			}
			if i == dropMalformed {
				r.c.observe(SecurityEvent{Kind: EventMalformed, Session: session[i], Count: n, Err: lastErr})
			}
		})
		if !valid {
			// Shutdown abandoned the report: nothing after it.
			return
		}
	}
}

// close stops the reports: nothing is reported after the report in
// progress, which Shutdown waits for within its bound.
func (r *dropReports) close() {
	r.lane.Close()
	r.lw.close()
}

// stats returns the counters.
func (r *dropReports) stats() DropStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return DropStats{
		ForeignSession:     r.total[dropForeignSession],
		Malformed:          r.total[dropMalformed],
		UnknownConnection:  r.total[dropUnknownConnection],
		Unmatched:          r.total[dropUnmatched],
		ReportsCoalesced:   r.coalesced,
		ReportsDropped:     r.c.packets.droppedReports(),
		TLSSessionsDropped: r.c.puts.droppedPuts(),
	}
}

// Drops returns the counts of the packets the session's reader dropped,
// over the life of the client. The reader does not report a dropped packet
// itself: a goroutine of the client logs one entry per reason (Warn for
// packets of another session and malformed SendUnitData, Debug for the
// others) with the drops since its previous report, and calls
// Metrics.OnDecodeError once for the malformed packets among them, with
// the latest error. Drops counted while a report runs are reported
// together next. Close stops the reports: it waits for a report in
// progress within its bound (WithCloseTimeout), counts it past the bound
// (Abandoned), and nothing is reported after it.
func (c *Client) Drops() DropStats { return c.drops.stats() }
