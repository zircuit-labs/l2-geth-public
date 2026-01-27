package model

type QuarantineType int

const (
	PoolQuarantineType QuarantineType = iota
	APIRejectedQuarantineType
	BlockPoolQuarantineType
	BlockDepositQuarantineType
)

var quarantineTypeStrings = map[QuarantineType]string{
	PoolQuarantineType:         "pool",
	APIRejectedQuarantineType:  "api_rejected",
	BlockPoolQuarantineType:    "block_pool",
	BlockDepositQuarantineType: "block_deposit",
}

func (qt QuarantineType) String() string {
	if s, ok := quarantineTypeStrings[qt]; ok {
		return s
	}
	return "unknown"
}
