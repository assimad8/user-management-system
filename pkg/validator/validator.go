package validator

import (
	"fmt"
	"regexp"
	"strings"
)

var emailPattern = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

// Errors collects multiple validation failures at once, so an HTTP
// caller gets one response listing everything wrong with their request
// instead of fixing one field, resubmitting, hitting the next error, etc.
type Errors map[string]string

func (e Errors) Error() string {
	var parts []string
	for field, msg := range e {
		parts = append(parts, fmt.Sprintf("%s: %s", field, msg))
	}
	return strings.Join(parts, "; ")
}

func (e Errors) HasErrors() bool {
	return len(e) > 0
}

// Validator accumulates field errors as you check a struct's fields.
type Validator struct {
	errors Errors
}

func New() *Validator {
	return &Validator{errors: make(Errors)}
}

func (v *Validator) Required(field, value string) *Validator {
	if strings.TrimSpace(value) == "" {
		v.errors[field] = "is required"
	}
	return v
}

func (v *Validator) MinLength(field, value string, min int) *Validator {
	if len(value) < min {
		v.errors[field] = fmt.Sprintf("must be at least %d characters", min)
	}
	return v
}

func (v *Validator) Email(field, value string) *Validator {
	if value != "" && !emailPattern.MatchString(value) {
		v.errors[field] = "must be a valid email address"
	}
	return v
}

// Errors returns nil (not an empty map) when validation passed, so callers
// can do `if err := v.Errors(); err != nil { ... }` naturally.
func (v *Validator) Errors() error {
	if !v.errors.HasErrors() {
		return nil
	}
	return v.errors
}
