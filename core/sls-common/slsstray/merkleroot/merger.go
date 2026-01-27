package merkleroot

import (
	"errors"
	"fmt"

	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
)

var (
	ErrConversionToStateElement = errors.New("failed to convert state element")
	ErrElementNotFound          = errors.New("cannot remove / update diff element that is not present in state")
)

//go:generate go tool mockgen -source merger.go -destination mock_merger.go -package merkleroot

type DiffData[T any] interface {
	ToModelData() T
	GetAction() models.DiffAction
	GetIdentifier() string
}

type StateData interface {
	GetIdentifier() string
}

type Merger[S StateData, D DiffData[S]] struct {
}

func NewMerger[S StateData, D DiffData[S]]() *Merger[S, D] {
	return &Merger[S, D]{}
}

// Merge merges a state slice with a diff slice and returns the new state
// returns index indicating where the merge starts
func (m *Merger[S, D]) Merge(state []S, diff []D) ([]S, int, error) {
	diffMap := make(map[string]D, len(diff))
	consumed := make(map[string]bool, len(diff))

	for _, d := range diff {
		id := d.GetIdentifier()
		if _, exists := diffMap[id]; exists {
			return nil, -1, fmt.Errorf("duplicate diff identifier: %s", id)
		}
		diffMap[id] = d
	}

	result := make([]S, 0, len(state))
	firstIndex := -1

	// Process state
	for i, s := range state {
		id := s.GetIdentifier()

		d, exists := diffMap[id]
		if !exists {
			result = append(result, s)
			continue
		}

		consumed[id] = true

		switch d.GetAction() {
		case models.AddAction:
			// add ignored if state element exists
			result = append(result, s)

		case models.UpdateAction:
			if firstIndex == -1 {
				firstIndex = i
			}
			result = append(result, d.ToModelData())

		case models.RemoveAction:
			if firstIndex == -1 {
				firstIndex = i
			}
			// removed → do not append

		default:
			return nil, -1, fmt.Errorf("unknown diff action: %s", d.GetAction())
		}
	}

	// Process remaining diffs
	for _, d := range diff {
		id := d.GetIdentifier()
		if consumed[id] {
			continue
		}

		switch d.GetAction() {
		case models.UpdateAction, models.RemoveAction:
			return nil, -1, ErrElementNotFound

		case models.AddAction:
			// first structural change is an add
			if firstIndex == -1 {
				firstIndex = len(state)
			}
			result = append(result, d.ToModelData())
		}
	}

	// Nothing changed
	if firstIndex == -1 {
		firstIndex = len(state)
	}

	return result, firstIndex, nil
}
