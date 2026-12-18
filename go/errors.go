package x448decaf

import (
	"fmt"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// ErrorCode identifies the specific Decaf448 or X448-Decaf failure category.
type ErrorCode = decaf448.ErrorCode

// Error represents a typed failure returned by Decaf448 and X448-Decaf operations.
//
// Matches sentinel errors (such as ErrInvalidSecretKey, ErrInvalidPublicKey, or
// ErrInvalidOutputLength) via errors.Is across both x448decaf and decaf448.
type Error = decaf448.Error

const (
	CodeInvalidScalar        ErrorCode = decaf448.CodeInvalidScalar
	CodeInvalidElement       ErrorCode = decaf448.CodeInvalidElement
	CodeInvalidSecretKey     ErrorCode = decaf448.CodeInvalidSecretKey
	CodeInvalidPublicKey     ErrorCode = decaf448.CodeInvalidPublicKey
	CodeInvalidTweak         ErrorCode = decaf448.CodeInvalidTweak
	CodeInvalidLength        ErrorCode = decaf448.CodeInvalidLength
	CodeInvalidHex           ErrorCode = decaf448.CodeInvalidHex
	CodeInvalidOutputLength  ErrorCode = "INVALID_OUTPUT_LENGTH"
	CodeIdentitySharedSecret ErrorCode = "IDENTITY_SHARED_SECRET"
	CodeClosedSharedKey      ErrorCode = "CLOSED_SHARED_KEY"
)

// Sentinel errors for errors.Is checks.
var (
	ErrInvalidScalar        = decaf448.ErrInvalidScalar
	ErrInvalidElement       = decaf448.ErrInvalidElement
	ErrInvalidSecretKey     = decaf448.ErrInvalidSecretKey
	ErrInvalidPublicKey     = decaf448.ErrInvalidPublicKey
	ErrInvalidTweak         = decaf448.ErrInvalidTweak
	ErrInvalidLength        = decaf448.ErrInvalidLength
	ErrInvalidHex           = decaf448.ErrInvalidHex
	ErrInvalidOutputLength  = decaf448.NewError(CodeInvalidOutputLength, "invalid derived key output length (must be at least 1 byte)")
	ErrIdentitySharedSecret = decaf448.NewError(CodeIdentitySharedSecret, "computed Diffie-Hellman shared point equaled the identity element")
	ErrClosedSharedKey      = decaf448.NewError(CodeClosedSharedKey, "SharedKey has been zeroized")
)

// NewError constructs a typed *Error with a custom message.
func NewError(code ErrorCode, message string) *Error {
	return decaf448.NewError(code, message)
}

// InvalidLengthError constructs an ErrInvalidLength error recording expected and actual byte counts.
func InvalidLengthError(expected, actual int) *Error {
	return decaf448.InvalidLengthError(expected, actual)
}

// ErrorFromStatus converts a negative x448decaf_status_t C ABI return code into a typed Go error.
func ErrorFromStatus(rc int) error {
	switch rc {
	case StatusOK:
		return nil
	case ErrCodeInvalidSecretKey:
		return ErrInvalidSecretKey
	case ErrCodeInvalidPublicKey:
		return ErrInvalidPublicKey
	case ErrCodeInvalidOutputLen:
		return ErrInvalidOutputLength
	case ErrCodeIdentitySecret:
		return ErrIdentitySharedSecret
	default:
		return fmt.Errorf("unexpected libx448decaf status code: %d", rc)
	}
}
