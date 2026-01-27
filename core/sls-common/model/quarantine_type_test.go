package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestQuarantineType_String(t *testing.T) {
	t.Parallel()

	tests := []struct {
		qt       QuarantineType
		expected string
	}{
		{PoolQuarantineType, "pool"},
		{APIRejectedQuarantineType, "api_rejected"},
		{BlockPoolQuarantineType, "block_pool"},
		{BlockDepositQuarantineType, "block_deposit"},
		{QuarantineType(999), "unknown"},
	}

	for _, tt := range tests {
		assert.Equal(t, tt.expected, tt.qt.String())
	}
}
