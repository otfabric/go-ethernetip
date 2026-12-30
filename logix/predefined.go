// SPDX-License-Identifier: MIT

package logix

// The predefined structures an instruction keeps its state in, with the
// members Logix Designer shows. 1756-PM020H does not allow them to be read
// or written as a whole: bind them [ByMember], and write the members meant
// with WriteMembers.
//
// The members of TIMER and COUNTER are those of the templates of a recorded
// 1756-L63 (testdata/captures), those of CONTROL and COUNTER those of an
// export of Logix Designer 35 (testdata/l5x/README.md).

// Timer is the predefined TIMER (TON, TOF, RTO); times in milliseconds.
type Timer struct {
	PRE, ACC   int32
	EN, TT, DN bool
}

// Counter is the predefined COUNTER (CTU, CTD).
type Counter struct {
	PRE, ACC           int32
	CU, CD, DN, OV, UN bool
}

// Control is the predefined CONTROL (array and file instructions).
type Control struct {
	LEN, POS                       int32
	EN, EU, DN, EM, ER, UL, IN, FD bool
}
