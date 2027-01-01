// SPDX-License-Identifier: MIT

package eds

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.eds")
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	for _, s := range []string{
		"",
		"\uFEFF[File]\nK = 1;",
		"[A]\nK = \"a\" \"b\", , {1, {2}}, 0x10, -4;",
		"[A]\nK = \"\\\\\", \"\\\"\";",
		"[A]\nK = ;\nL = , ;",
		valid,
		valid + "[Params]\n" + param("1", "0xC3", "2", `"n"`, "0xFF9C, 0x64, 0xFFFF") + "\tEnum1 = 0, \"a\", 0, \"b\";\n",
		valid + "[Assembly]\n\tAssem1 = \"a\", \"20 04 24 01\", 2, 0, ,, 8, Param1, 8, ;\n",
		valid + "[Connection Manager]\n\tConnection1 = 1, 0, 1e30, Assem1, , , , , , , , , \"c\", \"\", \"20 04 2C 01 2C 02\";\n",
		"[Device]\nVendCode=65536;ProdType=0xFFFF;ProdCode=0;MajRev=256;MinRev=0xFF;",
		valid + "[Assembly]\n\tAssem1 = \"a\", \"20 04 24 01\", 0, 0, ,, 524280, , 4294967295, ;\n",
		valid + "[Params]\n" + param("1", "0xC2", "65536", `"n"`, "0x80, 0x7F, 0xFFFFFFFFFFFFFFFF"),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		file, err := ParseString(s)
		if err != nil {
			if !errors.Is(err, ErrSyntax) || errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse: %v", err)
			}
			return
		}
		out := file.Format()
		again, err := ParseString(out)
		if err != nil {
			t.Fatalf("Format output does not parse: %v\n%q", err, out)
		}
		if !sameShape(file, again) {
			t.Fatalf("Parse(Format(f)) differs from f\n%q", out)
		}
		if out2 := again.Format(); out2 != out {
			t.Fatalf("Format is not stable:\n%q\n%q", out, out2)
		}
		// What Validate finds no error in, the views read and the generator
		// makes code of.
		valid := !slices.ContainsFunc(Validate(file), func(i Issue) bool { return i.Severity == Error })
		usable := func(what string, err error) {
			if err != nil && (valid || !errors.Is(err, ErrInvalid)) {
				t.Fatalf("%s: %v, and no error of Validate is %t\n%q", what, err, valid, s)
			}
		}
		_, err = file.Device()
		usable("Device", err)
		_, err = file.Params()
		usable("Params", err)
		_, err = file.Assemblies()
		usable("Assemblies", err)
		cs, err := file.Connections()
		usable("Connections", err)
		for _, c := range cs {
			c.Classes()
		}
		src, err := GenerateGo(file, GenerateOptions{})
		usable("GenerateGo", err)
		if again, err2 := GenerateGo(file, GenerateOptions{}); !bytes.Equal(src, again) || (err == nil) != (err2 == nil) {
			t.Fatalf("other code for the same file\n%q", s)
		}
	})
}

// An EPATH that parses has a text, which parses to the same path.
func FuzzParseEPATH(f *testing.F) {
	for _, s := range []string{"20 04 24 64 2C 65", "", "20 04 25 00 01", "34 04 01 00 0C 00 01 00 01 01 20 04", "2004", "20 0", "zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseEPATH(s)
		if err != nil {
			return
		}
		text, err := FormatEPATH(p)
		if err != nil {
			t.Fatalf("%q: %v has no text: %v", s, p, err)
		}
		q, err := ParseEPATH(text)
		if err != nil {
			t.Fatalf("%q became %q: %v", s, text, err)
		}
		if again, err := FormatEPATH(q); err != nil || again != text {
			t.Fatalf("%q became %q, then %q, %v", s, text, again, err)
		}
	})
}
