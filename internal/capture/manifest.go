// SPDX-License-Identifier: MIT

package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sync"
)

// Manifest is testdata/captures/manifest.json: the sources of the recorded
// traffic and, per file, where it came from, its checksum and its evidence
// class.
type Manifest struct {
	Schema   int               `json:"schema"`
	Acquired string            `json:"acquired"`
	Classes  map[string]string `json:"classes"`
	Sources  []Source          `json:"sources"`
	Files    []File            `json:"files"`
	// Examined lists files of the sources that are not here, and why.
	Examined []Examined `json:"examined"`
}

// Examined is a file of a source that is not in the corpus. One with an ID
// was read by the tests of the library before it was left out: what it
// holds is recorded as for a committed file, and who has the file can
// repeat the tests (LocalEnv).
type Examined struct {
	Source string `json:"source"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Why    string `json:"why"`

	ID          string   `json:"id,omitempty"`
	URL         string   `json:"url,omitempty"`
	Size        int64    `json:"size,omitempty"`
	Recorded    string   `json:"recorded,omitempty"`
	Class       string   `json:"class,omitempty"`
	Devices     []string `json:"devices,omitempty"`
	Peers       []string `json:"peers,omitempty"`
	Operations  []string `json:"operations,omitempty"`
	Limitations string   `json:"limitations,omitempty"`
}

// LocalEnv names a directory that holds examined files under their original
// names. With it, Cached adds the recordings among them (LoadLocal) to the
// corpus, so that every capture test reads them too.
const LocalEnv = "ETHERNETIP_LOCAL_CAPTURES"

// Source is one origin of captures.
type Source struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	Revision       string `json:"revision"`
	Licence        string `json:"licence"`
	Redistribution string `json:"redistribution"`
}

// File is one capture file.
type File struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	// Name is the file's name here, <client-or-peer>_<device>_<operation>
	// with the original extension (testdata/captures/README.md).
	Name         string `json:"name"`
	OriginalName string `json:"original_name"`
	Path         string `json:"path"` // in the source
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Recorded     string `json:"recorded"`
	// Class is the evidence class (A to D, see Manifest.Classes).
	Class string `json:"class"`
	// Storage is "raw" (committed byte-identical at Local) or "excerpt"
	// (Local is the excerpt; the raw file is fetched into the cache).
	Storage     string   `json:"storage"`
	Local       string   `json:"local"`
	MaxPerKind  int      `json:"maxPerKind,omitempty"`
	Devices     []string `json:"devices"`
	Peers       []string `json:"peers"`
	Operations  []string `json:"operations"`
	Limitations string   `json:"limitations"`
}

// ReadManifest reads manifest.json from the captures directory dir.
func ReadManifest(dir string) (Manifest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Manifest{}, err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile("manifest.json")
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("capture: manifest: %w", err)
	}
	return m, nil
}

// Recording is one file of the corpus, read into conversations.
type Recording struct {
	File          File
	Conversations []Conversation
}

// Load reads every capture of the corpus in the captures directory dir.
func Load(dir string) ([]Recording, error) {
	m, err := ReadManifest(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Recording, 0, len(m.Files))
	for _, f := range m.Files {
		convs, err := ReadFile(filepath.Join(dir, f.Local))
		if err != nil {
			return nil, fmt.Errorf("capture: %s: %w", f.ID, err)
		}
		out = append(out, Recording{File: f, Conversations: convs})
	}
	return out, nil
}

// LoadLocal reads the examined recordings (an ID, class A to C) of the
// manifest in the captures directory dir from the directory local. All must
// be there, with the checksums of the manifest: a run that was asked to
// read them does not pass without them. Generated files (class D) are not
// read.
func LoadLocal(dir, local string) ([]Recording, error) {
	m, err := ReadManifest(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(local)
	if err != nil {
		return nil, fmt.Errorf("capture: %s: %w", LocalEnv, err)
	}
	defer func() { _ = root.Close() }()
	var out []Recording
	for _, x := range m.Examined {
		if x.ID == "" || x.Class == "D" {
			continue
		}
		b, err := root.ReadFile(path.Base(x.Path))
		if err != nil {
			return nil, fmt.Errorf("capture: %s: %w", x.ID, err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != x.SHA256 {
			return nil, fmt.Errorf("capture: %s: not the file of the manifest", x.ID)
		}
		convs, err := Read(b)
		if err != nil {
			return nil, fmt.Errorf("capture: %s: %w", x.ID, err)
		}
		out = append(out, Recording{
			File: File{
				ID: x.ID, Source: x.Source, OriginalName: path.Base(x.Path), Path: x.Path, URL: x.URL,
				SHA256: x.SHA256, Size: x.Size, Recorded: x.Recorded, Class: x.Class,
				Devices: x.Devices, Peers: x.Peers, Operations: x.Operations, Limitations: x.Limitations,
			},
			Conversations: convs,
		})
	}
	return out, nil
}

// Get returns the recording of the file with manifest ID id.
func Get(recs []Recording, id string) (Recording, bool) {
	for _, r := range recs {
		if r.File.ID == id {
			return r, true
		}
	}
	return Recording{}, false
}

// Frame returns the message that frame n completed, and its conversation.
func (r Recording) Frame(n int) (Conversation, Message, bool) {
	for _, c := range r.Conversations {
		for _, m := range c.Messages {
			if m.Frame == n {
				return c, m, true
			}
		}
	}
	return Conversation{}, Message{}, false
}

// Exchange returns the exchange whose request frame n completed.
func (r Recording) Exchange(n int) (Exchange, bool) {
	for _, c := range r.Conversations {
		if c.Transport != TCP {
			continue
		}
		ex, _ := Exchanges(c)
		for _, e := range ex {
			if e.Request.Frame == n {
				return e, true
			}
		}
	}
	return Exchange{}, false
}

var (
	cacheMu sync.Mutex
	cache   = map[string][]Recording{}
)

// Cached is Load, read once per directory and process: the tests of a
// package share the corpus instead of reading its 30 MB for each test. The
// recordings of LocalEnv follow when it is set. The recordings must not be
// modified.
func Cached(dir string) ([]Recording, error) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if r, ok := cache[dir]; ok {
		return r, nil
	}
	r, err := Load(dir)
	if local := os.Getenv(LocalEnv); err == nil && local != "" {
		var l []Recording
		l, err = LoadLocal(dir, local)
		r = append(r, l...)
	}
	if err != nil {
		return nil, err
	}
	cache[dir] = r
	return r, nil
}
