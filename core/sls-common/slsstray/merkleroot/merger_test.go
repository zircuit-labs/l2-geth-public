package merkleroot

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	"go.uber.org/mock/gomock"
)

func TestMerger_Merge_Update(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	emptyState := []*MockStateData{}
	emptyDiff := []*MockDiffData[*MockStateData]{}

	// mock state element
	s := NewMockStateData(ctrl)
	s.EXPECT().GetIdentifier().AnyTimes().Return("id1")

	sCloneAdd := NewMockDiffData[*MockStateData](ctrl)
	sCloneAdd.EXPECT().GetIdentifier().AnyTimes().Return("id1")
	sCloneAdd.EXPECT().GetAction().AnyTimes().Return(models.AddAction)

	sCloneUpdate := NewMockDiffData[*MockStateData](ctrl)
	sCloneUpdate.EXPECT().GetIdentifier().AnyTimes().Return("id1")
	sCloneUpdate.EXPECT().GetAction().AnyTimes().Return(models.UpdateAction)
	sCloneUpdate.EXPECT().ToModelData().AnyTimes().Return(s)

	// mock diff element for addition
	d := NewMockDiffData[*MockStateData](ctrl)
	d.EXPECT().GetIdentifier().AnyTimes().Return("id2")
	d.EXPECT().GetAction().AnyTimes().Return(models.AddAction)

	s1 := NewMockStateData(ctrl)
	s1.EXPECT().GetIdentifier().AnyTimes().Return("id2")
	d.EXPECT().ToModelData().AnyTimes().Return(s1)

	// mock diff element for update
	d2 := NewMockDiffData[*MockStateData](ctrl)
	d2.EXPECT().GetIdentifier().AnyTimes().Return("id2")
	d2.EXPECT().GetAction().AnyTimes().Return(models.UpdateAction)

	s2 := NewMockStateData(ctrl)
	s2.EXPECT().GetIdentifier().AnyTimes().Return("id2")
	d2.EXPECT().ToModelData().AnyTimes().Return(s2)

	// mock diff element for removal
	d3 := NewMockDiffData[*MockStateData](ctrl)
	d3.EXPECT().GetIdentifier().AnyTimes().Return("id1")
	d3.EXPECT().GetAction().AnyTimes().Return(models.RemoveAction)

	s3 := NewMockStateData(ctrl)
	s3.EXPECT().GetIdentifier().AnyTimes().Return("id1")
	d3.EXPECT().ToModelData().AnyTimes().Return(s3)

	m := NewMerger[*MockStateData, *MockDiffData[*MockStateData]]()

	// testing add
	state1 := append(emptyState, s)          // state = []{id1}
	diff1 := append(emptyDiff, d)            // diff  = []{id2-add}
	next, idx, err := m.Merge(state1, diff1) // next = []{id1, id2}
	assert.NoError(t, err)
	assert.Equal(t, 2, len(next))
	assert.Equal(t, 1, idx) // must hash id2

	// testing update
	state2 := next                          // state = []{id1, id2}
	diff2 := append(emptyDiff, d2)          // diff  = []{id2-update}
	next, idx, err = m.Merge(state2, diff2) // next = []{id1, id2}
	assert.NoError(t, err)
	assert.Equal(t, 2, len(next))
	assert.Equal(t, 1, idx) // update need to re-hash id2-update

	// testing to add duplicates
	state3 := state2                         // state = []{id1, id2}
	diff3 := append(emptyDiff, sCloneAdd, d) // diff = []{id1-add, id2-add}
	next, idx, err = m.Merge(state3, diff3)  // next = []{id1, id2}
	assert.NoError(t, err)
	assert.Equal(t, 2, len(next))
	assert.Equal(t, 2, idx) // detect duplicates where idx increments

	// first element is an update
	state4 := state2                            // state = []{id1, id2}
	diff4 := append(emptyDiff, sCloneUpdate, d) // diff = []{id1-update, id2-add}
	next, idx, err = m.Merge(state4, diff4)     // next = []{id1, id2}
	assert.NoError(t, err)
	assert.Equal(t, 2, len(next))
	assert.Equal(t, idx, 0) // first element is rehashed

	// testing removal
	state5 := state2                        // state = []{id1, id2}
	diff5 := append(emptyDiff, d3)          // diff = []{id1-remove}
	next, idx, err = m.Merge(state5, diff5) // next = []{id2}
	assert.NoError(t, err)
	assert.Equal(t, 1, len(next))
	assert.Equal(t, 0, idx) // first element removed, hash from index 0
}

func TestMerger_Merge_UpdateNonExistent_WithMocks(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	state := []*MockStateData{}

	d := NewMockDiffData[*MockStateData](ctrl)
	d.EXPECT().GetIdentifier().Times(1).Return("id1")
	d.EXPECT().GetIdentifier().Times(1).Return("id1")
	d.EXPECT().GetAction().Return(models.UpdateAction)

	diff := []*MockDiffData[*MockStateData]{d}

	m := NewMerger[*MockStateData, *MockDiffData[*MockStateData]]()

	_, _, err := m.Merge(state, diff)
	assert.ErrorIs(t, err, ErrElementNotFound)
}
