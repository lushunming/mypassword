package core

import "fmt"

// ErrorCode is the wire error discriminator used by the reference clients.
type ErrorCode string

const (
	CodeVaultLocked      ErrorCode = "VAULT_LOCKED"
	CodeUnknownExtension ErrorCode = "UNKNOWN_EXTENSION"
	CodeNoPassword       ErrorCode = "NO_PASSWORD"
	CodeDataNotFound     ErrorCode = "DATA_NOT_FOUND"
	CodeBadField         ErrorCode = "BAD_FIELD"
	CodeBadPassword      ErrorCode = "BAD_PASSWORD"
	CodeBadRequest       ErrorCode = "BAD_REQUEST"
)

// VaultError is returned by every core operation that can fail.
type VaultError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

func (e *VaultError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

func NewError(code ErrorCode, format string, args ...any) *VaultError {
	return &VaultError{Code: code, Message: fmt.Sprintf(format, args...)}
}

func BadRequest(format string, args ...any) *VaultError {
	return NewError(CodeBadRequest, format, args...)
}

func BadField(format string, args ...any) *VaultError {
	return NewError(CodeBadField, format, args...)
}

func NotFound(format string, args ...any) *VaultError {
	return NewError(CodeDataNotFound, format, args...)
}
