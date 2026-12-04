// SPDX-License-Identifier: MIT

package testenv

import (
	"math/rand/v2"
	"net"
	"strconv"
)

// ExplicitPort returns the port number to try, at the attempt-th try (0,
// 1, ...), for a server that listens on TCP and opens its UDP socket on the
// same number (the EtherNet/IP explicit port). It takes in turn:
//
//   - "0": an ephemeral TCP port, which the system picks outside the TCP
//     ranges it excludes (Windows reserves such ranges); its UDP number may
//     be held by another test package;
//   - the number of a UDP port that was free a moment ago; its TCP number
//     may be excluded;
//   - a random number in [20000, 60000).
//
// Either kind of ephemeral number alone comes in order: on Windows, retries
// can walk a run of consecutive numbers that the other protocol cannot use.
// Alternating them with random numbers far apart ends such a run.
func ExplicitPort(attempt int) (string, error) {
	switch attempt % 3 {
	case 0:
		return "0", nil
	case 1:
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		return strconv.Itoa(c.LocalAddr().(*net.UDPAddr).Port), nil
	default:
		return strconv.Itoa(20000 + rand.IntN(40000)), nil
	}
}
