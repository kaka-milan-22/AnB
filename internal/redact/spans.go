package redact

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	// Include a truncated block through EOF rather than emitting its body.
	pemBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9][A-Z0-9 -]*?-----.*?(?:-----END [A-Z0-9][A-Z0-9 -]*?-----|\z)`)
	jsonField   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	assignment  = regexp.MustCompile(`(?:^|[ \t,;])[A-Za-z_][A-Za-z0-9_.-]*(?:\s*=\s*|:\s+)("(?:[^"\\]|\\.)*"|'[^']*'|[^\s,;]+)`)
	placeholder = regexp.MustCompile(placeholderRE.String() + "|" + unvaultedRE.String() + "|<agent-vault:HISTORY:[a-z0-9.-]+:[0-9]+>")
	scalarPart  = regexp.MustCompile(`[^\s,;|:]+`)
)

// All offsets refer to the original input. Generated placeholders never feed
// back into matching, and multi-line replacements cannot move scan hits.
type span struct {
	start, end int
	key        string // empty for a suspected unvaulted value
}

func (s span) name(content string) string {
	if s.key != "" {
		return s.key
	}
	return "UNVAULTED:sha256:" + sha256Prefix(content[s.start:s.end])
}

// visitGaps visits the portions of [start,end) outside sorted, disjoint
// protected ranges. A match may start or end outside the current field.
func visitGaps(start, end int, protected []span, visit func(int, int)) {
	i := sort.Search(len(protected), func(i int) bool { return protected[i].end > start })
	for ; i < len(protected) && protected[i].start < end; i++ {
		if start < protected[i].start {
			visit(start, protected[i].start)
		}
		start = protected[i].end
	}
	if start < end {
		visit(start, end)
	}
}

func candidates(content string, values map[string]string) []span {
	var spans, protected []span
	for _, m := range placeholder.FindAllStringIndex(content, -1) {
		protected = append(protected, span{start: m[0], end: m[1]})
	}
	// A key or even the word "vault" inside an existing placeholder can
	// itself be a stored value. Never search across those boundaries.
	visitGaps(0, len(content), protected, func(start, end int) {
		for value, key := range values {
			if value == "" {
				continue
			}
			for pos := start; pos < end; {
				i := strings.Index(content[pos:end], value)
				if i < 0 {
					break
				}
				pos += i
				spans = append(spans, span{pos, pos + len(value), key})
				pos += len(value)
			}
		}
	})
	// Keep the original matches for coalescing and restoration. Entropy
	// checks must see each remaining gap, even without a delimiter.
	excluded := coalesce(slices.Concat(protected, spans))
	for _, m := range pemBlock.FindAllStringIndex(content, -1) {
		spans = append(spans, span{m[0], m[1], ""})
	}
	visitGaps(0, len(content), protected, func(start, end int) {
		if end-start < highEntropyMinLength {
			return
		}
		for _, re := range secretPatterns {
			for _, m := range re.FindAllStringSubmatchIndex(content[start:end], -1) {
				// A pattern may include context, e.g. the Bearer scheme.
				if len(m) > 2 {
					m = m[2:]
				}
				spans = append(spans, span{start + m[0], start + m[1], ""})
			}
		}
	})

	// Evaluate each scalar independently, including text on either side of
	// an existing placeholder within the same scalar.
	checkEntropy := func(start, end int) {
		value := content[start:end]
		if len(value) >= highEntropyMinLength && !looksLikeNonSecret(value) && isHighEntropy(value) {
			spans = append(spans, span{start, end, ""})
		}
	}
	entropy := func(start, end int, whole bool) {
		// Within a gap, prefer individual tokens to absorbing surrounding
		// prose. For intact fields keep both whole and nested candidates.
		before := len(spans)
		for _, part := range scalarPart.FindAllStringIndex(content[start:end], -1) {
			if part[1]-part[0] < end-start {
				checkEntropy(start+part[0], start+part[1])
			}
		}
		if whole || len(spans) == before {
			checkEntropy(start, end)
		}
	}
	offset := 0
	for line := range strings.SplitSeq(content, "\n") {
		for _, re := range []*regexp.Regexp{jsonField, assignment} {
			fields := re.FindAllStringSubmatchIndex(line, -1)
			for _, m := range fields {
				start, end := offset+m[2], offset+m[3]
				if re == assignment {
					if end-start >= 2 && (content[start] == '"' || content[start] == '\'') && content[end-1] == content[start] {
						start++
						end--
					} else if len(fields) == 1 && strings.TrimSpace(line[:m[0]]) == "" {
						// Preserve coverage for unquoted passwords with punctuation
						// and spaces. Do not absorb following assignments.
						end = offset + len(strings.TrimRight(line, " \t\r"))
					}
				}
				if end-start < highEntropyMinLength || (re == assignment && (content[start] == '{' || content[start] == '[')) {
					continue
				}
				visitGaps(start, end, excluded, func(a, b int) {
					entropy(a, b, a == start && b == end)
				})
			}
		}
		offset += len(line) + 1
	}
	return spans
}

func coalesce(spans []span) []span {
	sort.Slice(spans, func(i, j int) bool {
		a, b := spans[i], spans[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.end != b.end {
			return a.end > b.end
		}
		return a.key > b.key // prefer a vault reference for identical ranges
	})
	out := spans[:0]
	previousCrossing := false
	for i := 0; i < len(spans); {
		s := spans[i]
		i++
		crossing := false
		for i < len(spans) && spans[i].start < s.end {
			// A contained match needs no additional masking. Crossing
			// matches must cover their union without exposing a suffix.
			if spans[i].end > s.end {
				s.end = spans[i].end
				s.key = ""
				crossing = true
			}
			i++
		}
		// An opaque region created by a crossing needs a literal boundary
		// for restoration. Combine it with any adjacent opaque region.
		if n := len(out); n > 0 && (crossing || previousCrossing) && out[n-1].end == s.start && out[n-1].key == "" && s.key == "" {
			out[n-1].end = s.end
			previousCrossing = true
			continue
		}
		out = append(out, s)
		previousCrossing = crossing
	}
	return out
}

// Redact replaces exact vault values and suspected secret spans.
func Redact(content string, values map[string]string) string {
	var b strings.Builder
	pos := 0
	for _, s := range coalesce(candidates(content, values)) {
		b.WriteString(content[pos:s.start])
		b.WriteString(placeholderPrefix + s.name(content) + ">")
		pos = s.end
	}
	b.WriteString(content[pos:])
	return b.String()
}

type Hit struct {
	Line int    `json:"line"`
	Key  string `json:"key"`
}

// Scan reports the original starting line of every replacement.
func Scan(content string, values map[string]string) (vaulted, suspects []Hit) {
	line, pos := 1, 0
	for _, s := range coalesce(candidates(content, values)) {
		line += strings.Count(content[pos:s.start], "\n")
		pos = s.start
		h := Hit{line, s.name(content)}
		if s.key != "" {
			vaulted = append(vaulted, h)
		} else {
			suspects = append(suspects, h)
		}
	}
	return vaulted, suspects
}
