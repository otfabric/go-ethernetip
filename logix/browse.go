// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"fmt"
	"strings"

	"github.com/otfabric/go-ethernetip/cip"
)

// ExternalAccess is what a tag lets a client outside the controller do: the
// External Access of Logix Designer.
type ExternalAccess uint8

// The external access of a tag. On the wire (attribute 10 of the Symbol
// object) read/write is 0, read only 2 and none 3, as pycomm3 and cB-Sigma's
// enip know it; the manual names the setting and not the attribute.
const (
	// AccessUnknown: not asked for, or a value without a known meaning.
	AccessUnknown ExternalAccess = iota
	AccessReadWrite
	AccessReadOnly
	AccessNone
)

// String returns the name Logix Designer uses.
func (a ExternalAccess) String() string {
	switch a {
	case AccessReadWrite:
		return "Read/Write"
	case AccessReadOnly:
		return "Read Only"
	case AccessNone:
		return "None"
	default:
		return "unknown"
	}
}

// externalAccess decodes attribute 10 of the Symbol object.
func externalAccess(b uint8) ExternalAccess {
	switch b {
	case 0:
		return AccessReadWrite
	case 2:
		return AccessReadOnly
	case 3:
		return AccessNone
	default:
		return AccessUnknown
	}
}

// wire encodes attribute 10 of the Symbol object.
func (a ExternalAccess) wire() uint8 {
	switch a {
	case AccessReadOnly:
		return 2
	case AccessNone:
		return 3
	default:
		return 0
	}
}

// TagKind says what a tag is, by the rules of 1756-PM020H (pages 42 and
// 43), and with it how the manual allows it to be accessed.
type TagKind uint8

// The kinds of a tag.
const (
	// KindSystem is a tag of the controller itself, not to be accessed.
	KindSystem TagKind = iota
	// KindProgram is the name of a program ("Program:Main").
	KindProgram
	// KindAtomic is a tag or array of an atomic type.
	KindAtomic
	// KindStruct is a tag of a user-defined type whose nested types are all
	// user-defined: it may be read and written as a whole.
	KindStruct
	// KindPredefined is a tag of a predefined type (TIMER, COUNTER, STRING):
	// the manual allows its atomic members by name, not the whole. STRING is
	// the exception this package makes (see StringTemplate).
	KindPredefined
	// KindRestricted is a tag of an Add-On-Defined type, an alias of a
	// module's tag, or of a user-defined type that contains such a type or a
	// predefined one: its atomic members by name, not the whole.
	KindRestricted
	// KindModule is a tag of an I/O module ("Local:1:I"): its atomic members
	// by name, not the whole.
	KindModule
)

// String returns a short name of the kind.
func (k TagKind) String() string {
	switch k {
	case KindProgram:
		return "program"
	case KindAtomic:
		return "atomic"
	case KindStruct:
		return "structure"
	case KindPredefined:
		return "predefined"
	case KindRestricted:
		return "restricted"
	case KindModule:
		return "module"
	default:
		return "system"
	}
}

// BrowsedTag is a tag of [Client.Browse].
type BrowsedTag struct {
	Tag
	Kind TagKind
}

// Browse reads the tags of the controller and of all its programs, and says
// of each what it is. It reads the template of every structure type in use.
// The controller's own tags are included, as KindSystem.
func (c *Client) Browse(ctx context.Context) ([]BrowsedTag, error) {
	tags, err := c.ListTags(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []BrowsedTag
	var programs []string
	add := func(ts []Tag) error {
		for _, t := range ts {
			k, err := c.kindOf(ctx, t)
			if err != nil {
				return fmt.Errorf("tag %s: %w", t.Name, err)
			}
			if k == KindProgram {
				programs = append(programs, t.Name)
			}
			out = append(out, BrowsedTag{Tag: t, Kind: k})
		}
		return nil
	}
	if err := add(tags); err != nil {
		return nil, err
	}
	for _, p := range programs {
		ts, err := c.ListTags(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("tags of %s: %w", p, err)
		}
		if err := add(ts); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Kind says what a tag of [Client.ListTags] is, as Browse does. It reads the
// templates that it needs and that the client does not hold.
func (c *Client) Kind(ctx context.Context, t Tag) (TagKind, error) { return c.kindOf(ctx, t) }

// kindOf applies the rules of 1756-PM020H, page 43, to a tag of ListTags.
func (c *Client) kindOf(ctx context.Context, t Tag) (TagKind, error) {
	name, program := t.Name, false
	if strings.HasPrefix(strings.ToLower(name), "program:") {
		if _, tag, ok := strings.Cut(name, "."); ok {
			name = tag
		} else {
			program = true
		}
	}
	switch {
	case program:
		return KindProgram, nil
	case t.Type.IsSystem() || strings.HasPrefix(name, "__"):
		return KindSystem, nil
	case strings.Contains(name, ":"):
		return KindModule, nil
	case !t.Type.IsStruct():
		// 0x001 to 0x0FF; a BOOL carries its bit above the type (page 13).
		if t.Type.Atomic() != 0 && (t.Type&0x0F00 == 0 || t.Type.Atomic() == cip.TypeBOOL && t.Type&0x0800 == 0) {
			return KindAtomic, nil
		}
		return KindSystem, nil
	case predefined(t.Type.Template()):
		return KindPredefined, nil
	case t.Type.Template() < 0x100:
		return KindSystem, nil
	}
	why, err := c.restricted(ctx, t.Type.Template(), nil)
	if err != nil {
		return 0, err
	}
	if why != "" {
		return KindRestricted, nil
	}
	return KindStruct, nil
}

// predefined reports whether a template instance is one of the controller's
// predefined types: user tags have the instances 0x100 to 0xEFF.
func predefined(id uint16) bool { return id >= 0xF00 }

// restricted returns why the manual does not allow a value of the template
// id to be accessed as a whole, and "" when it does: the rules 1, 3 and 4 of
// page 43, on the type and on the types nested in it. visited holds the types
// seen on the way: false while their members are looked at, true after, so
// that each is looked at once and a type that contains itself is found.
func (c *Client) restricted(ctx context.Context, id uint16, visited map[uint16]bool) (string, error) {
	if predefined(id) {
		if id == StringTemplate.ID {
			return "it contains the predefined type STRING", nil
		}
		return fmt.Sprintf("it contains the predefined type 0x%03X", id), nil
	}
	if id < 0x100 {
		return fmt.Sprintf("the template 0x%03X is not a user-defined type", id), nil
	}
	if done, ok := visited[id]; done {
		return "", nil
	} else if ok {
		return fmt.Sprintf("the template 0x%03X contains itself", id), nil
	}
	if visited == nil {
		visited = map[uint16]bool{}
	}
	visited[id] = false
	t, err := c.Template(ctx, id)
	if err != nil {
		return "", err
	}
	foreign := func(s string) bool { return strings.HasPrefix(s, "__") || strings.Contains(s, ":") }
	if foreign(t.Name) || len(t.Members) > 0 && foreign(t.Members[0].Name) {
		return fmt.Sprintf("%s is an Add-On-Defined or module-defined type", t.Name), nil
	}
	for _, m := range t.Members {
		if !m.Type.IsStruct() {
			continue
		}
		if why, err := c.restricted(ctx, m.Type.Template(), visited); why != "" || err != nil {
			return why, err
		}
	}
	visited[id] = true
	return "", nil
}
