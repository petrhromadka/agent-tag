// Package codesign reports the code signature of an executable file, as the
// operating system verifies it.
package codesign

// Info describes the code signature of an executable file.
type Info struct {
	Signed bool   `json:"signed"`            // the file carries its own signature
	Valid  bool   `json:"valid"`             // the OS verified that signature (macOS: chained to Apple's root)
	Signer string `json:"signer,omitempty"`  // publisher name (see platform files)
	TeamID string `json:"team_id,omitempty"` // macOS only
}
