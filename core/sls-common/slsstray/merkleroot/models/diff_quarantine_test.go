package models

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
)

func testQuarantine() *model.Quarantine {
	t := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := t.Add(24 * time.Hour)

	return &model.Quarantine{
		TxHash:            "0xabc123",
		QuarantinedAt:     t.Add(-1 * time.Hour),
		ReleasedAt:        t,
		ExpiresOn:         &expires,
		ReleasedReason:    "manual release",
		QuarantinedBy:     "system",
		QuarantinedReason: "spam",
		ReleasedBy:        "admin",
	}
}

func TestNewDiffQuarantine(t *testing.T) {
	q := testQuarantine()
	action := AddAction

	d := NewDiffQuarantine(action, q)
	assert.NotNil(t, d)
	assert.Equal(t, d.Action, action)
	assert.Equal(t, d.TxHash, q.TxHash)
	assert.Equal(t, d.ExpiresOn, q.ExpiresOn.Unix())
}

func TestDiffQuarantine_ToModelData(t *testing.T) {
	q := testQuarantine()
	d := NewDiffQuarantine(AddAction, q)

	modelQ := d.ToModelData()
	assert.NotNil(t, modelQ)
	assert.Equal(t, modelQ, q)
}

func TestDiffQuarantine_GetAction(t *testing.T) {
	action := RemoveAction
	q := testQuarantine()
	d := NewDiffQuarantine(action, q)
	assert.Equal(t, d.GetAction(), action)	
}

func TestDiffQuarantine_GetIdentifier(t *testing.T) {
	q := testQuarantine()
	d := NewDiffQuarantine(AddAction, q)
	id := d.GetIdentifier()
	assert.Equal(t, id, q.TxHash)
}
