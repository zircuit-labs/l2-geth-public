package models

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsDiffError(t *testing.T) {
	assert.True(t, IsDiffError(ErrAddAdmin))
	assert.True(t, IsDiffError(ErrUpdateAdmin))
	assert.True(t, IsDiffError(ErrRemoveAdmin))
	assert.True(t, IsDiffError(ErrAddQuarantine))
	assert.True(t, IsDiffError(ErrUpdateQuarantine))
	assert.True(t, IsDiffError(ErrRemoveQuarantine))

	assert.False(t, IsDiffError(assert.AnError))
}
