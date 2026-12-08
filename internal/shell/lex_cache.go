package shell

import "strings"

// LexCache shares tokenization across bounded reads of a single tool call.
// Its zero value is ready to use. A nil cache lexes without retaining results.
type LexCache struct {
	lexed     map[lexKey]LexedWords
	keysBytes int
}

type LexMode uint8

const (
	LexPOSIX LexMode = iota
	LexPowerShell
	LexCmd
	LexPOSIXCommands
	LexPowerShellCommands
	LexCmdCommands
)

type lexKey struct {
	text string
	mode LexMode
}

type LexedWords struct {
	Words, Patterns []string
	Expands         []bool
}

func (e *LexCache) Lex(text string, mode LexMode) LexedWords {
	// When there is no control syntax, command-position and argument
	// readers use the same words. Pattern tracking does not change them.
	if mode >= LexPOSIXCommands && !strings.ContainsAny(text, ";&|()\n#<>") {
		mode -= LexPOSIXCommands
	}
	key := lexKey{text, mode}
	if e != nil {
		if result, ok := e.lexed[key]; ok {
			return result
		}
	}
	var result LexedWords
	switch mode {
	case LexPOSIX, LexPOSIXCommands:
		result.Words, result.Patterns, result.Expands = posixRead(text, mode == LexPOSIX, mode == LexPOSIXCommands)
	case LexPowerShell, LexPowerShellCommands:
		result.Words, result.Patterns, result.Expands = PowerShellRead(text, mode == LexPowerShell, mode == LexPowerShellCommands)
	case LexCmd, LexCmdCommands:
		result.Words, result.Expands = CmdRead(text, mode == LexCmdCommands)
	}
	if e != nil {
		e.rememberLex(key, result)
	}
	return result
}

// Bound the extra storage retained when the readers see many distinct texts.
func (e *LexCache) rememberLex(key lexKey, Words LexedWords) {
	if len(e.lexed) >= 256 || e.keysBytes+len(key.text) > MaxCommandBytes {
		return
	}
	if e.lexed == nil {
		e.lexed = make(map[lexKey]LexedWords)
	}
	e.lexed[key] = Words
	e.keysBytes += len(key.text)
}

// Bare trusted prefixes cannot affect quoting, wildcard tracking or the word
// boundaries in their argument suffix. Reuse the dialect readings for that suffix.
func (e *LexCache) RememberSuffix(command, prefix, suffix string) {
	if suffix == "" || strings.Trim(command[len(prefix):], " \t\r\n") != suffix || strings.IndexFunc(prefix, func(r rune) bool {
		return !(r == ' ' || r == '-' || r == '.' || r == '_' ||
			r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) >= 0 {
		return
	}
	count := len(strings.Fields(prefix))
	for _, mode := range []LexMode{LexPOSIX, LexPowerShell, LexCmd} {
		key := lexKey{suffix, mode}
		if _, ok := e.lexed[key]; ok {
			continue
		}
		if full, ok := e.lexed[lexKey{command, mode}]; ok && count <= len(full.Words) {
			e.rememberLex(key, LexedWords{full.Words[count:], full.Patterns, full.Expands[count:]})
		}
	}
}
