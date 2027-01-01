// SPDX-License-Identifier: MIT

package logixsim

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
)

// Rule is a rule of the simulated layout. The rules were found in the
// structures that Evidence names; no document states them as a whole.
type Rule struct {
	ID       string
	Text     string
	Evidence string
}

// IDs of the rules.
const (
	RuleBit       = "bit"
	RuleSINT      = "sint"
	RuleINT       = "int"
	RuleWord      = "32-bit"
	RuleArray     = "array"
	RuleBOOLArray = "bool-array"
	RuleNested    = "nested"
	RuleString    = "string"
	RuleTimer     = "timer-counter"
	RuleSize      = "size"
)

const (
	manual    = "1756-PM020H"
	downloads = "templates that RSLogix 5000 downloads to a 1756-L61, firmware 16.20 (testdata/captures, malcolm-enip)"
)

var rules = []Rule{
	{RuleBit, "A BIT member is a BOOL at the offset of its hidden SINT, with its bit number 0 to 7.", manual + ", pages 48 and 49"},
	{RuleSINT, "A single SINT, a hidden one too, follows the member before it.", manual + ", page 49 (adjacent SINTs) and page 62 (STRUCT_A)"},
	{RuleINT, "A single INT follows the member before it when that ends at an even offset, and one octet later at the last octet of four. After the first octet of four it is not placed: 2 and 4 octets fit what is shown.", "MNetEvent and others of the " + downloads},
	{RuleWord, "A DINT or REAL, single or in an array, starts at a multiple of 4.", manual + ", pages 48 and 62"},
	{RuleArray, "An array of INT starts at a multiple of 4. It is not placed where the member before it ends 2 octets after one, and an array of SINT only where it ends at one: what else happens is not shown.", manual + ", page 48 (INT[12] after a SINT); MNetModuleDef of the " + downloads},
	{RuleBOOLArray, "An array of BOOL is an array of DWORDs, 32 BOOLs each, that starts at a multiple of 4.", manual + ", page 49; Coil_Array of the " + downloads},
	{RuleNested, "A single structure in a structure starts at a multiple of 4, whatever it holds.", "MNetInStat and MNetModuleDef of the " + downloads},
	{RuleString, "STRING is a DINT LEN and 82 SINTs DATA in 88 octets.", "the length 88 and the members as independent clients and the recordings have them (testdata/captures/README.md)"},
	{RuleTimer, "TIMER and COUNTER have the members and offsets of a recorded controller.", "1756-L63, firmware 15.4 (testdata/captures, controllogix-factorytalk)"},
	{RuleSize, "The size of a structure is rounded up to a multiple of 4.", "MNetBackplane and MNetEvent of the " + downloads},
}

// Rules returns the rules of the simulated layout.
func Rules() []Rule { return slices.Clone(rules) }

// Layout is the simulated layout of a data type.
type Layout struct {
	// Type is the name of the data type in the project.
	Type string
	// Template is what a client of the simulated controller reads. Its ID and
	// Handle are numbers of the simulation: a controller gives its own, and
	// how it calculates a handle is not known here. TIMER, COUNTER and STRING have the
	// recorded ones.
	Template logix.Template
	// Rules are the IDs of the rules that were used, in the order of Rules.
	Rules []string
}

// The predefined types with a recorded template. TestCaptureTemplatesOf1756L63
// of package logix compares them with the recording.
var predefined = []logix.Template{
	{ID: 0x0F82, Name: "COUNTER", Handle: 0x0F82, Size: 12, Members: append(control(), flags("CU", "CD", "DN", "OV", "UN")...)},
	{ID: 0x0F83, Name: "TIMER", Handle: 0x0F83, Size: 12, Members: append(control(), flags("EN", "TT", "DN")...)},
}

func control() []logix.Member {
	return []logix.Member{
		{Name: "CTL", Type: logix.NewAtomicType(cip.TypeDWORD, 0, 0)},
		{Name: "PRE", Type: logix.NewAtomicType(cip.TypeDINT, 0, 0), Offset: 4},
		{Name: "ACC", Type: logix.NewAtomicType(cip.TypeDINT, 0, 0), Offset: 8},
	}
}

// flags are bits of the last octet of CTL, from bit 7 down.
func flags(names ...string) []logix.Member {
	var ms []logix.Member
	for i, n := range names {
		ms = append(ms, logix.Member{Name: n, Type: logix.NewAtomicType(cip.TypeBOOL, 0, 0), Info: uint16(7 - i), Offset: 3})
	}
	return ms
}

const (
	// The range of user-defined templates (1756-PM020H, page 43).
	firstTemplate = 0x100
	lastTemplate  = 0xEFF
	// handleBase keeps the handles of the simulation apart from the recorded
	// ones, which are below it.
	handleBase = 0x1000
	// maxSize is the largest tag of the emulation.
	maxSize = 1 << 24
)

// layouter places the types of a project.
type layouter struct {
	p    *l5x.Project
	done map[string]*result // by name in lower case
	byID map[uint16]*Layout
	name map[uint16]map[string]int // the members of a layout, in lower case
	next uint16
	out  []Layout // a type after those it contains
}

type result struct {
	layout *Layout
	why    string // there is none
}

func newLayouter(p *l5x.Project) *layouter {
	l := &layouter{p: p, done: map[string]*result{}, byID: map[uint16]*Layout{}, name: map[uint16]map[string]int{}, next: firstTemplate}
	str := &Layout{Type: "STRING", Template: *logix.StringTemplate(), Rules: []string{RuleString}}
	l.done["string"], l.byID[str.Template.ID] = &result{layout: str}, str
	return l
}

// Layouts returns the simulated layouts of the data types of a project, a type
// after those it contains, and a finding for each type without one. TIMER and
// COUNTER are among them when a data type or a tag of the project needs them.
func Layouts(p *l5x.Project) ([]Layout, []Finding) {
	l := newLayouter(p)
	findings := l.all()
	for _, t := range p.Tags {
		_ = l.of(t.Type)
	}
	for _, g := range p.Programs {
		for _, t := range g.Tags {
			_ = l.of(t.Type)
		}
	}
	return l.out, findings
}

func (l *layouter) all() []Finding {
	var fs []Finding
	for i := range l.p.Types {
		t := &l.p.Types[i]
		if r := l.of(t.Name); r.layout == nil {
			fs = append(fs, Finding{Code: CodeLayout, Kind: FoundType, Name: t.Name, Msg: r.why, Line: t.Line, LeftOut: true})
		}
	}
	return fs
}

// of returns the layout of a type that is no atomic one. A type cannot contain
// itself, and the depth is limited: l5x.Parse refuses the file otherwise.
func (l *layouter) of(name string) *result {
	key := strings.ToLower(name)
	if r, ok := l.done[key]; ok {
		return r
	}
	r := &result{}
	if t, ok := l.p.Type(name); ok {
		if r.layout, r.why = l.place(t); r.layout != nil {
			l.out = append(l.out, *r.layout)
		}
	} else if i := slices.IndexFunc(predefined, func(t logix.Template) bool { return strings.EqualFold(t.Name, name) }); i >= 0 {
		r.layout = &Layout{Type: predefined[i].Name, Template: predefined[i], Rules: []string{RuleTimer}}
		l.out = append(l.out, *r.layout)
	} else {
		r.why = "the file does not describe it, and there is no evidence for it"
	}
	if r.layout != nil {
		l.byID[r.layout.Template.ID] = r.layout
	}
	l.done[key] = r
	return r
}

// member returns the member of a layout called name, without regard to case.
func (l *layouter) member(t *logix.Template, name string) *logix.Member {
	names := l.name[t.ID]
	if names == nil {
		names = make(map[string]int, len(t.Members))
		for i := range t.Members {
			names[strings.ToLower(t.Members[i].Name)] = i
		}
		l.name[t.ID] = names
	}
	if i, ok := names[strings.ToLower(name)]; ok {
		return &t.Members[i]
	}
	return nil
}

func roundUp(n, to int64) int64 { return (n + to - 1) / to * to }

func (l *layouter) place(t *l5x.DataType) (*Layout, string) {
	switch {
	case !t.Recognized():
		return nil, fmt.Sprintf("class %q and family %q have no known meaning", t.Class, t.Family)
	case len(t.Members) == 0:
		return nil, "it has no members"
	case len(t.Members) > math.MaxUint16:
		return nil, "it has more members than a template can count"
	}
	used := map[string]bool{RuleSize: true}
	hosts := map[string]int64{} // the hidden SINTs, by name in lower case
	var ms []logix.Member
	end := int64(0)
	for i := range t.Members {
		m := &t.Members[i]
		no := func(format string, args ...any) (*Layout, string) {
			return nil, fmt.Sprintf("member %s: %s", m.Name, fmt.Sprintf(format, args...))
		}
		if m.Host != "" {
			if (logix.Member{Name: m.Name}).Hidden() {
				return no("its name is that of a hidden member, and the file does not hide it")
			}
			at, ok := hosts[strings.ToLower(m.Host)]
			if !ok || m.Bit < 0 || m.Bit > 7 {
				return no("bit %d of %s, which is no single hidden SINT before it", m.Bit, m.Host)
			}
			used[RuleBit] = true
			ms = append(ms, logix.Member{Name: m.Name, Type: logix.NewAtomicType(cip.TypeBOOL, 0, 0), Info: uint16(m.Bit), Offset: uint32(at)})
			continue
		}
		// A client knows a hidden member by its name (logix.Member.Hidden).
		switch named := (logix.Member{Name: m.Name}).Hidden(); {
		case m.Hidden && !named:
			return no("it is hidden in the file, and its name does not tell a client")
		case named && !m.Hidden:
			return no("its name is that of a hidden member, and the file does not hide it")
		}
		if m.Dimension < 0 || m.Dimension > math.MaxUint16 {
			return no("an array of %d elements", m.Dimension)
		}
		out := logix.Member{Name: m.Name, Info: uint16(m.Dimension)}
		var size, start int64
		var rule string
		dims, count := min(m.Dimension, 1), int64(max(m.Dimension, 1))
		switch typ := strings.ToUpper(m.Type); {
		case typ == "SINT" && dims == 0:
			rule, start, size = RuleSINT, end, 1
			out.Type = logix.NewAtomicType(cip.TypeSINT, 0, 0)
		case typ == "SINT":
			if end%4 != 0 {
				return no("no evidence for where an array of SINT starts after octet %d", end)
			}
			rule, start, size = RuleArray, end, count
			out.Type = logix.NewAtomicType(cip.TypeSINT, 1, 0)
		case typ == "INT" && dims == 0:
			if end%4 == 1 {
				return no("no evidence for where an INT starts after octet %d", end)
			}
			rule, start, size = RuleINT, roundUp(end, 2), 2
			out.Type = logix.NewAtomicType(cip.TypeINT, 0, 0)
		case typ == "INT":
			if end%4 == 2 {
				return no("no evidence for where an array of INT starts after octet %d", end)
			}
			rule, start, size = RuleArray, roundUp(end, 4), 2*count
			out.Type = logix.NewAtomicType(cip.TypeINT, 1, 0)
		case typ == "DINT" || typ == "REAL":
			rule, start, size = RuleWord, roundUp(end, 4), 4*count
			out.Type = logix.NewAtomicType(codes[typ], dims, 0)
		case typ == "BOOL" && dims == 1 && m.Dimension%32 == 0:
			rule, start, size = RuleBOOLArray, roundUp(end, 4), count/8
			out.Type, out.Info = logix.NewAtomicType(cip.TypeDWORD, 1, 0), uint16(m.Dimension/32)
		case l.p.TypeKind(m.Type) == l5x.TypeAtomic:
			return no("no evidence for where a member of the type %s starts", arrayOf(m))
		default:
			if dims != 0 {
				return no("no evidence for the layout of an array of structures (%s)", arrayOf(m))
			}
			r := l.of(m.Type)
			if r.layout == nil {
				return no("%s: %s", m.Type, r.why)
			}
			for _, id := range r.layout.Rules {
				used[id] = true
			}
			rule, start, size = RuleNested, roundUp(end, 4), int64(r.layout.Template.Size)
			out.Type = logix.NewStructType(r.layout.Template.ID, 0)
		}
		used[rule] = true
		if m.Hidden && rule == RuleSINT {
			hosts[strings.ToLower(m.Name)] = start
		}
		if end = start + size; end > maxSize {
			return no("the structure is larger than 16 MiB")
		}
		out.Offset = uint32(start)
		ms = append(ms, out)
	}
	if l.next > lastTemplate {
		return nil, "more data types than there are template numbers for"
	}
	id := l.next
	l.next++
	layout := &Layout{Type: t.Name, Template: logix.Template{ID: id, Name: t.Name, Handle: handleBase + id, Size: uint32(roundUp(end, 4)), Members: ms}}
	for _, r := range rules {
		if used[r.ID] {
			layout.Rules = append(layout.Rules, r.ID)
		}
	}
	return layout, ""
}

func arrayOf(m *l5x.Member) string {
	if m.Dimension == 0 {
		return m.Type
	}
	return fmt.Sprintf("%s[%d]", m.Type, m.Dimension)
}

// codes are the type codes of the atomic types (1756-PM020H, page 11, and the
// catalog of package cip).
var codes = map[string]cip.DataType{
	"BOOL": cip.TypeBOOL, "SINT": cip.TypeSINT, "INT": cip.TypeINT, "DINT": cip.TypeDINT, "LINT": cip.TypeLINT,
	"USINT": cip.TypeUSINT, "UINT": cip.TypeUINT, "UDINT": cip.TypeUDINT, "ULINT": cip.TypeULINT,
	"REAL": cip.TypeREAL, "LREAL": cip.TypeLREAL,
}
