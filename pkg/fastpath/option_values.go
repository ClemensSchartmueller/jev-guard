package fastpath

import (
	"slices"
	"strings"
)

// valueKind is the type of an option's value. Every kind rejects shell syntax: values are
// read from the lexed words, and the raw command has already been checked for
// metacharacters.
type valueKind uint8

const (
	// valueUint is one or more decimal digits.
	valueUint valueKind = iota + 1
	// valueInt is a valueUint with an optional leading "+" or "-".
	valueInt
	// valueEnum is one of the option's enum values, exactly as spelled.
	valueEnum
	// valueSafeString is printable ASCII without whitespace, quotes, shell metacharacters,
	// pattern characters, "=" or a leading "-" (see isSafeOptionString).
	valueSafeString
	// valueLineRange is two valueUint joined by a comma, such as 10,20.
	valueLineRange
	// valueFilterText is a pipeline filter's pattern or character set (see isFilterText).
	valueFilterText
	// valueFilterChar is one filter text character, such as a field delimiter.
	valueFilterChar
	// valueFieldList is one field, character or byte position or range for cut: 2, -2, 2-, 2-5.
	valueFieldList
	// valueSortKey is one sort key without a comma: a field, an optional .character and
	// ordering letters, such as 2, 2n or 1.3r.
	valueSortKey
)

// optionForm is a way of passing a value to an option.
type optionForm uint8

const (
	// formAttached appends the value to the option: -n20.
	formAttached optionForm = 1 << iota
	// formSeparate passes the value as the next word: -n 20.
	formSeparate
	// formEquals joins option and value with "=": --lines=20.
	formEquals
)

// valueOption is an option that takes a typed value.
type valueOption struct {
	name string
	kind valueKind
	enum []string
	// forms defaults to attached and separate for a short option (-n) and to equals and
	// separate for a long one (--lines).
	forms optionForm
}

// valueOptions returns options of one kind with the default forms.
func valueOptions(kind valueKind, names ...string) []valueOption {
	options := make([]valueOption, len(names))
	for i, name := range names {
		options[i] = valueOption{name: name, kind: kind}
	}
	return options
}

func (o valueOption) allowedForms() optionForm {
	if o.forms != 0 {
		return o.forms
	}
	if strings.HasPrefix(o.name, "--") {
		return formEquals | formSeparate
	}
	return formAttached | formSeparate
}

// words returns how many words, starting at words[i], spell this option with a valid value:
// 1 for the attached and equals forms, 2 for the separate form, or 0.
func (o valueOption) words(words []string, i int) int {
	word, forms := words[i], o.allowedForms()
	switch {
	case word == o.name:
		if forms&formSeparate != 0 && i+1 < len(words) && o.accepts(words[i+1]) {
			return 2
		}
	case forms&formEquals != 0 && strings.HasPrefix(word, o.name+"="):
		if o.accepts(word[len(o.name)+1:]) {
			return 1
		}
	case forms&formAttached != 0 && strings.HasPrefix(word, o.name):
		if o.accepts(word[len(o.name):]) {
			return 1
		}
	}
	return 0
}

func (o valueOption) accepts(value string) bool {
	switch o.kind {
	case valueUint:
		return isUint(value)
	case valueInt:
		if strings.HasPrefix(value, "+") || strings.HasPrefix(value, "-") {
			value = value[1:]
		}
		return isUint(value)
	case valueEnum:
		return slices.Contains(o.enum, value)
	case valueSafeString:
		return isSafeOptionString(value)
	case valueLineRange:
		start, end, ok := strings.Cut(value, ",")
		return ok && isUint(start) && isUint(end)
	case valueFilterText:
		return isFilterText(value)
	case valueFilterChar:
		return value == "=" || len(value) == 1 && isFilterText(value)
	case valueFieldList:
		start, end, ranged := strings.Cut(value, "-")
		if ranged && start == "" {
			return isUint(end)
		}
		return isUint(start) && (!ranged || end == "" || isUint(end))
	case valueSortKey:
		return isSortKey(value)
	}
	return false
}

func isUint(value string) bool {
	return value != "" && strings.Trim(value, "0123456789") == ""
}

// unsafeOptionStringBytes are the characters a safe option string never holds: quotes,
// escapes, shell metacharacters and expansions, pattern characters, "=", which would make
// the equals form ambiguous, and ",", which PowerShell reads as an array separator.
const unsafeOptionStringBytes = "\"'`\\$&|;<>(){}[]*?!^%@#~=,"

// isSafeOptionString reports whether a string value is printable ASCII without whitespace or
// any unsafeOptionStringBytes, and does not start with "-", so it cannot pass for an option.
func isSafeOptionString(value string) bool {
	if value == "" || value[0] == '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= ' ' || c > '~' || strings.IndexByte(unsafeOptionStringBytes, c) >= 0 {
			return false
		}
	}
	return true
}
