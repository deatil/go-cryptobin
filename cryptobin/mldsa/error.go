package mldsa

import (
    "github.com/deatil/go-cryptobin/tool/errors"
)

// append error
func (this MLDSA) AppendError(err ...error) MLDSA {
    this.Errors = append(this.Errors, err...)
    return this
}

// return error
func (this MLDSA) Error() error {
    return errors.Join(this.Errors...)
}
