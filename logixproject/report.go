// SPDX-License-Identifier: MIT

package logixproject

import (
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-ethernetip/l5x"
)

// Outcome is the result of a comparison.
type Outcome uint8

const (
	// Indeterminate: something that counts cannot be verified. It is not a
	// kind of compatible.
	Indeterminate Outcome = iota
	// Compatible: what is required is there and agrees.
	Compatible
	// Incompatible: a difference is certain.
	Incompatible
	// Excluded: outside what is compared, a safety part for example. It
	// changes no other outcome.
	Excluded
)

// String returns the outcome in lower case.
func (o Outcome) String() string {
	switch o {
	case Compatible:
		return "compatible"
	case Incompatible:
		return "incompatible"
	case Excluded:
		return "excluded"
	default:
		return "indeterminate"
	}
}

// DeclarationKind is what a [Declaration] declares.
type DeclarationKind string

// Kinds of declarations. DeclaredController stands for the comparison with a
// controller as a whole: that its tags did not change meanwhile. It can make a
// report Indeterminate and never Compatible.
const (
	DeclaredController DeclarationKind = "controller"
	DeclaredType       DeclarationKind = "type"
	DeclaredProgram    DeclarationKind = "program"
	DeclaredTag        DeclarationKind = "tag"
)

// Codes of a [Reason].
const (
	// CodeMissing: the declaration is not on the other side, or cannot be
	// shown not to be.
	CodeMissing = "missing"
	// CodeExcluded: one side leaves the declaration out.
	CodeExcluded = "excluded"
	// CodeKind: base, alias, produced or consumed; CodeUsage: local or a
	// kind of parameter.
	CodeKind  = "kind"
	CodeUsage = "usage"
	// CodeType and CodeDimensions: the data type of a tag and its size.
	CodeType       = "type"
	CodeDimensions = "dimensions"
	// CodeAccess: the external access as declared for the tag;
	// CodeEffectiveAccess: what is left of it through aliases and members.
	CodeAccess          = "access"
	CodeEffectiveAccess = "effective-access"
	CodeConstant        = "constant"
	// CodeAlias: what an alias stands for.
	CodeAlias = "alias-target"
	// CodeMembers: the members of a type, with type, size and place of a
	// bit; CodeMemberAccess: their external access.
	CodeMembers      = "members"
	CodeMemberAccess = "member-access"
	// CodeFamily: whether a type is a string type; CodeClass: whose type it
	// is, as the file says it ("User").
	CodeFamily = "family"
	CodeClass  = "class"
	// CodeNotDescribed: a type that the file names and does not describe.
	CodeNotDescribed = "type-not-described"
	// CodeNotSeen: a type that no tag of the controller shows.
	CodeNotSeen = "type-not-seen"
	// CodeChange: the controller does not tell whether its tags changed
	// during the comparison.
	CodeChange = "change-mark"
)

// ReasonCodes returns all codes of a [Reason], sorted. Which outcome comes
// with a code depends on what the two sides tell: [Reason] has it.
func ReasonCodes() []string {
	return []string{
		CodeAccess, CodeAlias, CodeChange, CodeClass, CodeConstant, CodeDimensions, CodeEffectiveAccess, CodeExcluded, CodeFamily,
		CodeKind, CodeMemberAccess, CodeMembers, CodeMissing, CodeType, CodeNotDescribed, CodeNotSeen, CodeUsage,
	}
}

// Reason is why a declaration is not [Compatible].
type Reason struct {
	Outcome Outcome
	// Code is one of the Code constants; [ReasonCodes] has them all.
	Code string
	// Member is the member of the data type that it is about, empty when it
	// is about the declaration as a whole.
	Member string
	// Exclusion is the code of the exclusion ([l5x.Exclusion]) for
	// [CodeExcluded], whichever side leaves the declaration out.
	Exclusion string
	// Required and Actual are what the two sides have, where the reason is
	// about something that both can have: a type ("DINT"), dimensions
	// ("[10,2]", "[]" for a single value), an access ("Read/Write",
	// "unknown"), a constant ("yes", "no", "unknown"), a kind, a usage, a
	// class or family, the storage of an alias, or what a member is ("DINT[4]").
	// Empty: that side has or tells nothing. They are as the file or the
	// controller writes them and can hold any character.
	Required, Actual string
	// Msg says it all in words, for people.
	Msg string
}

// Declaration is the result for one declaration that is required.
type Declaration struct {
	Kind DeclarationKind
	// Name is the full name as the required project writes it. The name of a
	// type that is not described can hold any character.
	Name string
	// Outcome is the worst of Reasons and of the declarations in Needs.
	Outcome Outcome
	// Reasons are the declaration's own: empty when it agrees.
	Reasons []Reason
	// Needs are the data types it is made of.
	Needs []*Declaration
}

// graphic escapes what is not graphic in a text for people, such as a line
// feed or the start of a terminal's control sequence: a file or a controller
// can hold anything.
func graphic(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strconv.IsGraphic(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

func (d *Declaration) add(o Outcome, code, msg string) {
	d.addReason(Reason{Outcome: o, Code: code, Msg: msg})
}

func (d *Declaration) addReason(r Reason) {
	r.Msg = graphic(r.Msg)
	d.Reasons = append(d.Reasons, r)
}

func (d *Declaration) need(t *Declaration) {
	if t != nil {
		d.Needs = append(d.Needs, t)
	}
}

// needMembers adds the types of the members of t, each once.
func (d *Declaration) needMembers(t *l5x.DataType, typ func(name string) *Declaration) {
	seen := map[*Declaration]bool{nil: true}
	for i := range t.Members {
		if n := typ(t.Members[i].Type); !seen[n] {
			seen[n] = true
			d.need(n)
		}
	}
}

// Report is the result of a comparison.
type Report struct {
	// Outcome is that of all declarations: Incompatible when one is, else
	// Indeterminate when one is, else Compatible when one is. A report in
	// which nothing was compared is not Compatible.
	Outcome Outcome
	// Declarations are the declarations that are required: data types by
	// name, then programs and tags in the order of the file.
	Declarations []*Declaration
	// Additional are the programs, tags and types that only the other side
	// has. They are not required and change no outcome.
	Additional []Addition
}

// Addition is a declaration that is not required and is there. A type and a
// tag can have the same name.
type Addition struct {
	Kind DeclarationKind
	Name string
}

// Declaration returns the result for a declaration, with its name as
// written.
func (r *Report) Declaration(kind DeclarationKind, name string) (*Declaration, bool) {
	for _, d := range r.Declarations {
		if d.Kind == kind && lower(d.Name) == lower(name) {
			return d, true
		}
	}
	return nil, false
}

// Acceptance is something that cannot be verified and that a caller answers
// for ([Report.OutcomeAccepting]).
type Acceptance struct {
	// Code is that of the reasons ([ReasonCodes]).
	Code string
	// Kind and Name limit it to the reasons of one declaration, or of all
	// with the name when Kind is empty. Without a name it is for every
	// declaration: [CodeNotDescribed] then also covers a data type that is
	// missing by mistake, and with the name TIMER only the predefined one.
	Kind DeclarationKind
	Name string
}

// covers reports whether a accepts the reason r of declaration d.
func (a *Acceptance) covers(d *Declaration, r *Reason) bool {
	return r.Outcome == Indeterminate && a.Code == r.Code &&
		(a.Kind == "" || a.Kind == d.Kind) && (a.Name == "" || lower(a.Name) == lower(d.Name))
}

// OutcomeAccepting returns what the outcome of the report would be if the
// caller answered for some of what could not be verified: for example
// [CodeConstant] and [CodeMemberAccess], which no controller tells. A
// difference that is certain cannot be accepted.
//
// What is accepted is an assumption of the caller and no verified fact. The
// report does not change and keeps every reason. The result permits nothing:
// it is no ground for a write, and does not replace the checks of
// [logix.Bind].
func (r *Report) OutcomeAccepting(accepted ...Acceptance) Outcome {
	return r.outcome(accepted, map[*Declaration]Outcome{})
}

// outcome returns the outcome of the report and leaves that of each
// declaration in done.
func (r *Report) outcome(accept []Acceptance, done map[*Declaration]Outcome) Outcome {
	all := make([]Outcome, 0, len(r.Declarations))
	for _, d := range r.Declarations {
		o := d.outcome(accept, done)
		if d.Kind == DeclaredController && o == Compatible {
			continue // nothing that is declared was compared by that
		}
		all = append(all, o)
	}
	return total(all)
}

// finish sets the outcomes, once all reasons are there.
func (r *Report) finish() *Report {
	done := map[*Declaration]Outcome{}
	r.Outcome = r.outcome(nil, done)
	for _, d := range r.Declarations {
		d.Outcome = done[d]
	}
	return r
}

func (d *Declaration) outcome(accept []Acceptance, done map[*Declaration]Outcome) Outcome {
	if o, ok := done[d]; ok {
		return o
	}
	all := []Outcome{Compatible}
	for i := range d.Reasons {
		r := &d.Reasons[i]
		if r.Outcome == Excluded {
			done[d] = Excluded
			return Excluded
		}
		if !slices.ContainsFunc(accept, func(a Acceptance) bool { return a.covers(d, r) }) {
			all = append(all, r.Outcome)
		}
	}
	for _, n := range d.Needs {
		all = append(all, n.outcome(accept, done))
	}
	done[d] = total(all)
	return done[d]
}

// total is the outcome of several.
func total(all []Outcome) Outcome {
	for _, o := range []Outcome{Incompatible, Indeterminate, Compatible, Excluded} {
		if slices.Contains(all, o) {
			return o
		}
	}
	return Indeterminate
}
