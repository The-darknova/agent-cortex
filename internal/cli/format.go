package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// ExitError carries an explicit process exit code (1, 2, or 3).
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// NewExitError constructs an ExitError with the given code and message.
func NewExitError(code int, msg string) error {
	return &ExitError{Code: code, Err: errors.New(msg)}
}

// WrapExitError wraps an existing error with an exit code.
func WrapExitError(code int, err error) error {
	if err == nil {
		return nil
	}
	var existing *ExitError
	if errors.As(err, &existing) {
		return err
	}
	return &ExitError{Code: code, Err: err}
}

// WriteJSON writes a single compact JSON document followed by a newline.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// WriteError writes an error to stderr in --compact or --json format.
func WriteError(w io.Writer, jsonMode bool, code int, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if jsonMode {
		_ = WriteJSON(w, struct {
			Error string `json:"error"`
			Code  int    `json:"code"`
		}{
			Error: msg,
			Code:  code,
		})
		return
	}
	_, _ = fmt.Fprintf(w, "error: %s\n", msg)
}

// EstimateTokens computes the conservative max of word-based and char-based token estimators
// defined in SPEC.md §1.1.
func EstimateTokens(s string) int {
	wordEst := int(math.Ceil(float64(len(strings.Fields(s))) * 1.35))
	charEst := int(math.Ceil(float64(len(s)) / 4.0))
	if wordEst > charEst {
		return wordEst
	}
	return charEst
}
