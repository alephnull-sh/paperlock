package policy

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ContainsWildcard reports whether s contains IAM/FFIC glob wildcards `*` or `?`.
func ContainsWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

// MatchGlob performs bounded, non-backtracking glob matching where `*` matches
// zero or more characters (including `/` and `:`) and `?` matches any single
// Unicode code point. Runs in O(len(pattern)*len(value)) worst-case time with
// zero heap allocations.
func MatchGlob(pattern, value string, ignoreCase bool) bool {
	px, vx := 0, 0
	nextPx, nextVx := 0, 0
	hasStar := false

	for px < len(pattern) || vx < len(value) {
		if px < len(pattern) {
			pr, pw := utf8.DecodeRuneInString(pattern[px:])
			switch pr {
			case '*':
				hasStar = true
				nextPx = px + pw
				nextVx = vx
				px += pw
				continue
			case '?':
				if vx < len(value) {
					_, vw := utf8.DecodeRuneInString(value[vx:])
					px += pw
					vx += vw
					continue
				}
			default:
				if vx < len(value) {
					vr, vw := utf8.DecodeRuneInString(value[vx:])
					if runesEqual(pr, vr, ignoreCase) {
						px += pw
						vx += vw
						continue
					}
				}
			}
		}
		if hasStar && nextVx < len(value) {
			_, vw := utf8.DecodeRuneInString(value[nextVx:])
			nextVx += vw
			px = nextPx
			vx = nextVx
			continue
		}
		return false
	}
	return true
}

func runesEqual(a, b rune, ignoreCase bool) bool {
	if a == b {
		return true
	}
	if !ignoreCase {
		return false
	}
	return unicode.ToLower(a) == unicode.ToLower(b)
}
