package models

import (
	"time"

	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
)

type DiffQuarantine struct {
	Action            DiffAction `json:"action"`
	TxHash            string     `json:"transactionHash"`
	QuarantinedAt     int64      `json:"quarantinedAt"`
	ReleasedAt        int64      `json:"releasedAt"`
	ExpiresOn         int64      `json:"expiresOn"`
	ReleasedReason    string     `json:"releasedReason,omitempty"`
	QuarantinedBy     string     `json:"quarantinedBy,omitempty"`
	QuarantinedReason string     `json:"quarantinedReason,omitempty"`
	ReleasedBy        string     `json:"releasedBy,omitempty"`
}

func NewDiffQuarantine(action DiffAction, q *model.Quarantine) *DiffQuarantine {
	var unix int64
	if q.ExpiresOn != nil {
		unix = q.ExpiresOn.Unix()
	}
	return &DiffQuarantine{
		Action:            action,
		TxHash:            q.TxHash,
		QuarantinedAt:     q.QuarantinedAt.Unix(),
		ReleasedAt:        q.ReleasedAt.Unix(),
		ExpiresOn:         unix,
		ReleasedReason:    q.ReleasedReason,
		QuarantinedBy:     q.QuarantinedBy,
		QuarantinedReason: q.QuarantinedReason,
		ReleasedBy:        q.ReleasedBy,
	}
}

func (q *DiffQuarantine) ToModelData() *model.Quarantine {
	expiresOn := time.Unix(q.ExpiresOn, 0).UTC()
	return &model.Quarantine{
		TxHash:            q.TxHash,
		QuarantinedAt:     time.Unix(q.QuarantinedAt, 0).UTC(),
		ReleasedAt:        time.Unix(q.ReleasedAt, 0).UTC(),
		ExpiresOn:         &expiresOn,
		ReleasedReason:    q.ReleasedReason,
		QuarantinedBy:     q.QuarantinedBy,
		QuarantinedReason: q.QuarantinedReason,
		ReleasedBy:        q.ReleasedBy,
	}
}

func (q *DiffQuarantine) GetAction() DiffAction {
	return q.Action
}

func (q *DiffQuarantine) GetIdentifier() string {
	return q.TxHash
}
