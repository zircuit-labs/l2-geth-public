package models

import (
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
)

type DiffAdmin struct {
	Action  DiffAction `json:"action"`
	Address string     `json:"address"`
}

func NewDiffAdmin(action DiffAction, admin *model.Admin) *DiffAdmin {
	return &DiffAdmin{Action: action, Address: admin.Address}
}

func (a *DiffAdmin) ToModelData() *model.Admin {
	return &model.Admin{Address: a.Address}
}

func (a *DiffAdmin) GetAction() DiffAction {
	return a.Action
}

func (a *DiffAdmin) GetIdentifier() string {
	return a.Address
}
