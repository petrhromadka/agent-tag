// Package ui is the one source of the verdict language of agent-tag: the
// colours, glyphs and words that the dashboard, the report and 'agent-tag
// top' use for what an agent is, what the gateway did with a request, where
// an approval stands, and how serious a finding is.
//
// The tables below are the source. 'go generate ./internal/ui' writes them
// into the three renderers: a region of the dashboard's app.css, the
// report's tokens_gen.go and the terminal UI's tokens_gen.go. A test fails
// when a generated file is out of date, and when a verdict class of
// internal/reconcile has no token. Nothing at run time reads this package.
package ui

//go:generate go run ./gen

// Tone is the three colours of one kind of thing: a tinted background, the
// ink that reads on it, and the mark colour for bars, dots and borders. Ink
// on the background reaches 4.5:1 and the mark on a page surface reaches 3:1
// (the test checks both).
type Tone struct {
	BG, Ink, Bar string
}

// Token is a kind of thing with its colours in the light and the dark theme.
type Token struct {
	// Name is the key: the part of a custom property after the group.
	Name        string
	Light, Dark Tone
	// Word is the label people read.
	Word string
}

// Verdict is one of the five verdict classes. The glyph is the same on every
// surface, so a person who knows one knows all three.
type Verdict struct {
	Token
	// Reconcile is the verdict word of internal/reconcile this class shows.
	// Mine is the verified verdict of a key that is the reader's own, so it
	// has the verdict word "verified" and the Mine flag of the row.
	Reconcile string
	// Glyph is the symbol; ASCII stands in for a terminal that cannot draw it.
	Glyph, ASCII string
	// Icon is the name of the dashboard's line icon that draws the glyph.
	Icon string
	// Fill is how the class is drawn in a bar without colour: a different
	// block for each class, so the bar reads in a monochrome terminal.
	Fill, ASCIIFill string
	// ANSI is the color of the class in the terminal's own 16 colors. Dark
	// and Light are 256-color indexes for the themes of those names, and
	// Bright the 16-color index the high-contrast theme uses.
	ANSI, Dark256, Light256, Bright int
	// Help says in a sentence what the class is.
	Help string
}

// Verdicts are the five verdict classes, worst first. The glyphs are
// fixed: × ! ◇ ○ ✓.
var Verdicts = []Verdict{
	{
		Token: Token{Name: "invalid", Word: "Claim invalid",
			Light: Tone{"#fde2e2", "#8c1616", "#d12f2f"}, Dark: Tone{"#4d1a1a", "#ffb9b9", "#ef6b6b"}},
		Reconcile: "claim-invalid", Glyph: "×", ASCII: "x", Icon: "x", Fill: "▚", ASCIIFill: "x",
		ANSI: 1, Dark256: 203, Light256: 160, Bright: 9,
		Help: "Claims a tag it has no right to",
	},
	{
		Token: Token{Name: "untagged", Word: "Untagged",
			Light: Tone{"#fdeccb", "#6b3a00", "#b86e00"}, Dark: Tone{"#4a3407", "#ffd685", "#f0a92e"}},
		Reconcile: "untagged", Glyph: "!", ASCII: "!", Icon: "bang", Fill: "░", ASCIIFill: ".",
		ANSI: 3, Dark256: 221, Light256: 130, Bright: 11,
		Help: "A known agent that runs with no tag",
	},
	{
		Token: Token{Name: "other", Word: "Other owner",
			Light: Tone{"#e8e4fb", "#3b2f94", "#6552d0"}, Dark: Tone{"#2b2660", "#c5bfff", "#8f82f0"}},
		Reconcile: "other-owner", Glyph: "◇", ASCII: "~", Icon: "diamond", Fill: "▒", ASCIIFill: "=",
		ANSI: 5, Dark256: 141, Light256: 55, Bright: 13,
		Help: "A valid tag of another trusted owner",
	},
	{
		Token: Token{Name: "verified", Word: "Verified",
			Light: Tone{"#d9eff4", "#0b4d59", "#14788c"}, Dark: Tone{"#0f3b43", "#86dfea", "#3bb6c9"}},
		Reconcile: "verified", Glyph: "○", ASCII: "o", Icon: "ring", Fill: "▓", ASCIIFill: "-",
		ANSI: 6, Dark256: 80, Light256: 30, Bright: 14,
		Help: "A valid tag of a key you trust",
	},
	{
		Token: Token{Name: "mine", Word: "Mine",
			Light: Tone{"#dcf3e5", "#0b5128", "#178a49"}, Dark: Tone{"#11392a", "#8be9b1", "#3fc47a"}},
		Reconcile: "verified", Glyph: "✓", ASCII: "+", Icon: "check", Fill: "█", ASCIIFill: "#",
		ANSI: 2, Dark256: 114, Light256: 28, Bright: 10,
		Help: "A valid tag of your own key",
	},
}

// Neutral is the tone of what carries no verdict: totals, idle marks, text
// on a chart axis.
var Neutral = Token{Name: "neutral", Word: "Neutral",
	Light: Tone{"#e8ebf0", "#323a47", "#687386"}, Dark: Tone{"#262d38", "#cdd3de", "#8a94a6"}}

// Traffic is what the gateway did with a request. A refused request is
// always hatched as well as red, so the chart reads without colour.
var Traffic = []Token{
	{Name: "through", Word: "Let through",
		Light: Tone{"#dcf3e5", "#0b5128", "#178a49"}, Dark: Tone{"#11392a", "#8be9b1", "#3fc47a"}},
	{Name: "refused", Word: "Refused",
		Light: Tone{"#fde2e2", "#8c1616", "#d12f2f"}, Dark: Tone{"#4d1a1a", "#ffb9b9", "#ef6b6b"}},
	{Name: "error", Word: "Error",
		Light: Tone{"#fdeccb", "#6b3a00", "#b86e00"}, Dark: Tone{"#4a3407", "#ffd685", "#f0a92e"}},
	{Name: "would-refuse", Word: "Would refuse",
		Light: Tone{"#e8e4fb", "#3b2f94", "#6552d0"}, Dark: Tone{"#2b2660", "#c5bfff", "#8f82f0"}},
}

// State is where an approval, a launch or a tag stands. The Approvals page
// and the timeline use the same words and colours for the same state.
var State = []Token{
	{Name: "waiting", Word: "Waiting",
		Light: Tone{"#fdeccb", "#6b3a00", "#b86e00"}, Dark: Tone{"#4a3407", "#ffd685", "#f0a92e"}},
	{Name: "approved", Word: "Approved",
		Light: Tone{"#dcf3e5", "#0b5128", "#178a49"}, Dark: Tone{"#11392a", "#8be9b1", "#3fc47a"}},
	{Name: "expired", Word: "Expired",
		Light: Tone{"#e8ebf0", "#323a47", "#687386"}, Dark: Tone{"#262d38", "#cdd3de", "#8a94a6"}},
	{Name: "used", Word: "Used",
		Light: Tone{"#d9eff4", "#0b4d59", "#14788c"}, Dark: Tone{"#0f3b43", "#86dfea", "#3bb6c9"}},
	{Name: "denied", Word: "Denied",
		Light: Tone{"#fde2e2", "#8c1616", "#d12f2f"}, Dark: Tone{"#4d1a1a", "#ffb9b9", "#ef6b6b"}},
	{Name: "ended", Word: "Ended",
		Light: Tone{"#e8ebf0", "#323a47", "#687386"}, Dark: Tone{"#262d38", "#cdd3de", "#8a94a6"}},
	{Name: "running", Word: "Running",
		Light: Tone{"#e5ecff", "#173fb0", "#1f4fd6"}, Dark: Tone{"#1a2645", "#b0c6ff", "#8eadff"}},
}

// Severity is how serious a finding or an attention row is: at most four
// levels, so that a person can keep them apart.
var Severity = []Token{
	{Name: "high", Word: "High",
		Light: Tone{"#fde2e2", "#8c1616", "#d12f2f"}, Dark: Tone{"#4d1a1a", "#ffb9b9", "#ef6b6b"}},
	{Name: "medium", Word: "Medium",
		Light: Tone{"#fdeccb", "#6b3a00", "#b86e00"}, Dark: Tone{"#4a3407", "#ffd685", "#f0a92e"}},
	{Name: "low", Word: "Low",
		Light: Tone{"#e8e4fb", "#3b2f94", "#6552d0"}, Dark: Tone{"#2b2660", "#c5bfff", "#8f82f0"}},
	{Name: "info", Word: "Info",
		Light: Tone{"#e8ebf0", "#323a47", "#687386"}, Dark: Tone{"#262d38", "#cdd3de", "#8a94a6"}},
}

// Group is a family of tokens: the prefix of its custom properties and its
// tokens.
type Group struct {
	Prefix string
	Tokens []Token
}

// Groups lists every family of tokens in the order the generated files
// write them. The verdicts and the neutral tone have no prefix: they are
// --mine-bg, --invalid-ink, --neutral-bar.
func Groups() []Group {
	v := make([]Token, len(Verdicts))
	for i := range Verdicts {
		v[i] = Verdicts[i].Token
	}
	return []Group{
		{"", v},
		{"", []Token{Neutral}},
		{"traffic-", Traffic},
		{"state-", State},
		{"sev-", Severity},
	}
}

// ByReconcile returns the classes that show a verdict word of
// internal/reconcile: "verified" shows two, verified and mine.
func ByReconcile(word string) []Verdict {
	var out []Verdict
	for _, v := range Verdicts {
		if v.Reconcile == word {
			out = append(out, v)
		}
	}
	return out
}

// Find returns the verdict class with this name ("mine", "other").
func Find(name string) (Verdict, bool) {
	for _, v := range Verdicts {
		if v.Name == name {
			return v, true
		}
	}
	return Verdict{}, false
}
