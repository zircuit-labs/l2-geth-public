package models

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
)

func testAdmin() *model.Admin {
	return &model.Admin{
		Address: "0xadmin123",
	}
}

func TestNewDiffAdmin(t *testing.T) {
	admin := testAdmin()
	action := AddAction

	d := NewDiffAdmin(action, admin)
	assert.NotNil(t, d)
	assert.Equal(t, d.Action, action)
	assert.Equal(t, d.Address, admin.Address)
}

func TestDiffAdmin_ToModelData(t *testing.T) {
	admin := testAdmin()
	d := NewDiffAdmin(AddAction, admin)

	modelAdmin := d.ToModelData()
	assert.NotNil(t, modelAdmin)
	assert.Equal(t, modelAdmin.Address, admin.Address)
}

func TestDiffAdmin_GetAction(t *testing.T) {
	admin := testAdmin()
	action := RemoveAction
	d := NewDiffAdmin(action, admin)
	assert.Equal(t, d.GetAction(), action)
}

func TestDiffAdmin_GetIdentifier(t *testing.T) {
	admin := testAdmin()
	d := NewDiffAdmin(AddAction, admin)
	id := d.GetIdentifier()
	assert.Equal(t, id, admin.Address)
}
