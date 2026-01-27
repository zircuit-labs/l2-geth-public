package models

import "errors"

var (
	ErrAddAdmin                   = errors.New("diff admin to be added already exists")
	ErrUpdateAdmin                = errors.New("diff admin to be updated does not exist")
	ErrRemoveAdmin                = errors.New("diff admin to be removed does not exist")
	ErrAddQuarantine              = errors.New("diff quarantine to be added already exists")
	ErrUpdateQuarantine           = errors.New("diff quarantine to be updated does not exist")
	ErrRemoveQuarantine           = errors.New("diff quarantine to be removed does not exist")
)

func IsDiffError(err error) bool {
    return errors.Is(err, ErrAddAdmin) ||
        errors.Is(err, ErrUpdateAdmin) ||
        errors.Is(err, ErrRemoveAdmin) ||
        errors.Is(err, ErrAddQuarantine) ||
        errors.Is(err, ErrUpdateQuarantine) ||
        errors.Is(err, ErrRemoveQuarantine)
}
