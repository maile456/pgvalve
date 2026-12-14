package sqlparse

import (
	"strings"
	"unicode"
)

// TokenKind classifies lexical tokens in PostgreSQL SQL.
type TokenKind int

const (
	TokWord        TokenKind = iota // Unquoted keyword or identifier
	TokQuotedIdent                  // "quoted identifier"
	TokString                       // 'single quoted', E'escaped', $$dollar quoted$$
	TokNumber                       // Numeric literal (int, float, hex)
	TokParam                        // $1, $2 positional parameter
	TokSymbol                       // Operators and punctuation: (, ), ,, ;, =, !=, ::, etc.
)

// Token is a single lexical token produced by Lex.
type Token struct {
	Kind  TokenKind
	Raw   string // Original slice from input
	Upper string // Uppercased value for TokWord (empty for strings/numbers)
	Pos   int    // Byte offset in input
}

// Lex tokenizes PostgreSQL SQL, stripping line comments (-- ...) and nested
// block comments (/* /* ... */ */), and properly preserving single-quoted,
// E-escaped, double-quoted, and dollar-quoted ($tag$...$tag$) literals.
func Lex(sql string) []Token {
	n := len(sql)
	tokens := make([]Token, 0, 32)
	i := 0

	for i < n {
		c := sql[i]

		// Skip whitespace
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' {
			i++
			continue
		}

		// Line comment: -- ... \n
		if c == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// Nested block comment: /* ... */
		if c == '/' && i+1 < n && sql[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
				} else if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			continue
		}

		// PostgreSQL E'...' or e'...' escape string literal
		if (c == 'E' || c == 'e') && i+1 < n && sql[i+1] == '\'' {
			start := i
			i += 2
			for i < n {
				if sql[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, Token{Kind: TokString, Raw: sql[start:i], Pos: start})
			continue
		}

		// Single-quoted string literal ('...' with '' escaping)
		if c == '\'' {
			start := i
			i++
			for i < n {
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, Token{Kind: TokString, Raw: sql[start:i], Pos: start})
			continue
		}

		// Double-quoted identifier ("..." with "" escaping)
		if c == '"' {
			start := i
			i++
			for i < n {
				if sql[i] == '"' {
					if i+1 < n && sql[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			raw := sql[start:i]
			tokens = append(tokens, Token{Kind: TokQuotedIdent, Raw: raw, Pos: start})
			continue
		}

		// Positional parameter ($1, $2) OR dollar-quoted string ($$...$$ or $tag$...$tag$)
		if c == '$' {
			// Check positional param: $ followed by digits
			if i+1 < n && isDigit(sql[i+1]) {
				start := i
				i++
				for i < n && isDigit(sql[i]) {
					i++
				}
				tokens = append(tokens, Token{Kind: TokParam, Raw: sql[start:i], Pos: start})
				continue
			}
			// Check dollar-quote opening tag: $[ident]$
			if tagEnd, ok := matchDollarTag(sql, i); ok {
				start := i
				tag := sql[i : tagEnd+1]
				i = tagEnd + 1
				closeIdx := strings.Index(sql[i:], tag)
				if closeIdx >= 0 {
					i += closeIdx + len(tag)
				} else {
					i = n
				}
				tokens = append(tokens, Token{Kind: TokString, Raw: sql[start:i], Pos: start})
				continue
			}
		}

		// Numeric literal
		if isDigit(c) || (c == '.' && i+1 < n && isDigit(sql[i+1])) {
			start := i
			if c == '0' && i+1 < n && (sql[i+1] == 'x' || sql[i+1] == 'X') {
				i += 2
				for i < n && isHexDigit(sql[i]) {
					i++
				}
			} else {
				for i < n && (isDigit(sql[i]) || sql[i] == '_') {
					i++
				}
				if i < n && sql[i] == '.' {
					i++
					for i < n && (isDigit(sql[i]) || sql[i] == '_') {
						i++
					}
				}
				if i < n && (sql[i] == 'e' || sql[i] == 'E') {
					i++
					if i < n && (sql[i] == '+' || sql[i] == '-') {
						i++
					}
					for i < n && isDigit(sql[i]) {
						i++
					}
				}
			}
			tokens = append(tokens, Token{Kind: TokNumber, Raw: sql[start:i], Pos: start})
			continue
		}

		// Word (keyword or unquoted identifier)
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentCont(sql[i]) {
				i++
			}
			raw := sql[start:i]
			tokens = append(tokens, Token{
				Kind:  TokWord,
				Raw:   raw,
				Upper: strings.ToUpper(raw),
				Pos:   start,
			})
			continue
		}

		// Multi-char operators: ::, !=, <>, <=, >=, ||, ->, ->>
		if i+1 < n {
			two := sql[i : i+2]
			if two == "::" || two == "!=" || two == "<>" || two == "<=" || two == ">=" || two == "||" {
				tokens = append(tokens, Token{Kind: TokSymbol, Raw: two, Pos: i})
				i += 2
				continue
			}
			if two == "->" {
				if i+2 < n && sql[i+2] == '>' {
					tokens = append(tokens, Token{Kind: TokSymbol, Raw: "->>", Pos: i})
					i += 3
					continue
				}
				tokens = append(tokens, Token{Kind: TokSymbol, Raw: two, Pos: i})
				i += 2
				continue
			}
		}

		// Single-char symbol
		tokens = append(tokens, Token{Kind: TokSymbol, Raw: sql[i : i+1], Pos: i})
		i++
	}

	return tokens
}

func matchDollarTag(sql string, pos int) (int, bool) {
	n := len(sql)
	if pos >= n || sql[pos] != '$' {
		return 0, false
	}
	if pos+1 < n && sql[pos+1] == '$' {
		return pos + 1, true
	}
	if pos+1 >= n || !isIdentStart(sql[pos+1]) {
		return 0, false
	}
	j := pos + 2
	for j < n && (isIdentStart(sql[j]) || isDigit(sql[j])) {
		j++
	}
	if j < n && sql[j] == '$' {
		return j, true
	}
	return 0, false
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isHexDigit(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80 && unicode.IsLetter(rune(b))
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || isDigit(b) || b == '$'
}
