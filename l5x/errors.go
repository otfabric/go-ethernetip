// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	// ErrSyntax reports a file that is not an L5X file: XML that is not
	// well-formed, another root element, a document type declaration, an
	// encoding other than UTF-8.
	ErrSyntax = errors.New("l5x: not an L5X file")

	// ErrUnsupported reports a schema revision other than 1.0.
	ErrUnsupported = errors.New("l5x: unsupported schema revision")

	// ErrInvalid reports a file that contradicts itself or lacks what it must
	// have: a name used twice, a data type that contains itself, an alias of
	// itself, a bit without its host.
	ErrInvalid = errors.New("l5x: invalid project")

	// ErrLimit reports a file above one of the [Limits].
	ErrLimit = errors.New("l5x: limit exceeded")

	// ErrNotFound reports a name that the project does not declare.
	ErrNotFound = errors.New("l5x: not declared")

	// ErrUnresolved reports a name that the file mentions and does not
	// describe: a tag of a module, a member of a type that is not in the
	// file. It is no statement that the name is wrong.
	ErrUnresolved = errors.New("l5x: not described by the file")
)

// Error is a failure of [Parse] or [Project.Lookup] with its place. Err is
// one of the sentinel errors of the package.
type Error struct {
	// Line is the line of the file, 0 when there is none.
	Line int
	// Where names what it is about, for example "Program:Main.Speed".
	Where string
	Msg   string
	Err   error
}

// message formats text for people. What it quotes from a file or a caller can
// hold anything: characters that are not graphic, such as a line feed or the
// start of a terminal's control sequence, are escaped.
func message(format string, args ...any) string {
	var b strings.Builder
	for _, r := range fmt.Sprintf(format, args...) {
		if strconv.IsGraphic(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

// Error returns for example l5x: invalid project: line 12: "Motor.Speed": no data type.
func (e *Error) Error() string {
	s := e.Err.Error()
	if e.Line > 0 {
		s += ": line " + strconv.Itoa(e.Line)
	}
	if e.Where != "" {
		s += ": " + strconv.QuoteToGraphic(e.Where)
	}
	return s + ": " + e.Msg
}

// Unwrap returns the sentinel error.
func (e *Error) Unwrap() error { return e.Err }
