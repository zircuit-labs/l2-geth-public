package slsstray

import (
	"testing"
	"time"

	"github.com/holiman/uint256"
	"github.com/stretchr/testify/assert"
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	straymodels "github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	"github.com/zircuit-labs/l2-geth/core/types"
	gomock "go.uber.org/mock/gomock"
)

func sampleSnapshot(t *testing.T) *Snapshot {
	ts, err := time.Parse(time.RFC3339, "2023-10-26T10:30:00Z")
	assert.Equal(t, nil, err)

	tx := types.NewTx(&types.LegacyTx{})
	detector := "test detector"
	reason := "test reason"
	snapshot := &Snapshot{
		Admin: []*model.Admin{{Address: "0x4441A244464a444e4444DA504447715c7eA30445"}},
		Quarantine: []*model.Quarantine{{},
			{
				ExpiresOn:         &ts,
				TxData:            tx.Data(),
				TxHash:            tx.Hash().String(),
				Data:              tx.Data(),
				QuarantinedAt:     ts,
				QuarantinedReason: reason,
				QuarantinedBy:     detector,
				ReleasedAt:        ts,
				ReleasedReason:    reason,
				ReleasedBy:        "0x4441A244464a444e4444DA504447715c7eA30443",
				IsReleased:        false,
				From:              "0x4441A244464a444e4444DA504447715c7eA30444",
				To:                "0x4441A244464a444e4444DA504447715c7eA30442",
				Nonce:             1,
				Loss:              uint256.NewInt(1),
				Value:             uint256.NewInt(1),
				QuarantineType:    model.PoolQuarantineType,
			},
		},
	}
	return snapshot
}

func TestApplySnapshot(t *testing.T) {
	t.Parallel()

	gen := NewMerklerootGenerator()
	snapshot := sampleSnapshot(t)

	_, err := gen.ApplySnapshot(snapshot)
	assert.NoError(t, err)
	mr := gen.GetMerkleRoot()

	expected := fullRoot(snapshot.Admin, snapshot.Quarantine)
	assert.Equal(t, mr, expected)

	// modify snapshot and check that hash differs
	snapshot.Quarantine[1].IsReleased = true // does not work because the field is discarded in JSON with json:"-"
	snapshot.Quarantine[1].ReleasedBy = "0x0012200"

	_, err = gen.ApplySnapshot(snapshot)
	assert.NoError(t, err)
	mr2 := gen.GetMerkleRoot()

	assert.NotEqual(t, mr2, mr)
}

func TestApplySnapshot_Error(t *testing.T) {
	gen := NewMerklerootGenerator()
	_, err := gen.ApplySnapshot(nil)
	assert.ErrorIs(t, err, ErrNoSnapshot)
}

func TestApplyDiff(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	// Mock merger interfaces
	mockAdminMerger := NewMockMerger[*model.Admin, *models.DiffAdmin](ctrl)
	mockQuarantineMerger := NewMockMerger[*model.Quarantine, *models.DiffQuarantine](ctrl)

	// Setup initial state
	admin := &model.Admin{Address: "0xabc"}
	quarantine := &model.Quarantine{}
	gen := NewMerklerootGenerator()
	gen.state.Admin = []*model.Admin{admin}
	gen.state.Quarantine = []*model.Quarantine{quarantine}

	gen.adminMerger = mockAdminMerger
	gen.quarantineMerger = mockQuarantineMerger

	// Setup diff
	diffAdmin := &models.DiffAdmin{Action: models.AddAction, Address: "0xdef"}
	diffQuarantine := &models.DiffQuarantine{Action: models.AddAction, TxHash: "0x123"}
	diff := &Diff{
		Admin:      []*models.DiffAdmin{diffAdmin},
		Quarantine: []*models.DiffQuarantine{diffQuarantine},
	}

	// Mock merge behavior
	mockAdminMerger.
		EXPECT().
		Merge(gen.state.Admin, diff.Admin).
		Return([]*model.Admin{admin, {Address: "0xdef"}}, 0, nil)

	mockQuarantineMerger.
		EXPECT().
		Merge(gen.state.Quarantine, diff.Quarantine).
		Return([]*model.Quarantine{quarantine, {TxHash: "0x123"}}, 0, nil)

	// Apply diff
	ms, err := gen.ApplyDiff(diff)
	assert.NoError(t, err)
	assert.True(t, ms >= 0)

	// Check that state updated
	assert.Len(t, gen.state.Admin, 2)
	assert.Len(t, gen.state.Quarantine, 2)

	// Check that Merkle root is updated (non-empty)
	assert.NotEmpty(t, gen.GetMerkleRoot())
}

func TestApplyDiff_Error(t *testing.T) {
	gen := NewMerklerootGenerator()
	_, err := gen.ApplyDiff(nil)
	assert.ErrorIs(t, err, ErrNoDiff)
}

func fullRoot(admins []*model.Admin, qs []*model.Quarantine) string {
	adminHasher := merkleroot.NewHasher[*model.Admin]()
	for _, a := range admins {
		adminHasher.Write(a)
	}

	quarantineHasher := merkleroot.NewHasher[*model.Quarantine]()
	for _, q := range qs {
		quarantineHasher.Write(q)
	}

	rootHasher := merkleroot.NewHasher[[]byte]()
	rootHasher.Write(adminHasher.Get())
	rootHasher.Write(quarantineHasher.Get())

	return rootHasher.String()
}

func TestApplySnapshotAndDiff(t *testing.T) {
	snapshot := sampleSnapshot(t)
	gen := NewMerklerootGenerator()
	_, err := gen.ApplySnapshot(snapshot)
	assert.NoError(t, err)
	snapshotMerkleroot := gen.GetMerkleRoot()

	diffAdmin := &models.DiffAdmin{Action: models.AddAction, Address: "0xdef"}          // Address is identifier (see models/diff_admin.go)
	diffQuarantine := &models.DiffQuarantine{Action: models.AddAction, TxHash: "0x123"} // TxHash is identifier (see models/diff_quarantine.go)
	diffQuarantineUpdate := &models.DiffQuarantine{Action: models.UpdateAction, TxHash: "0x123", QuarantinedBy: "somebody"}
	diff1 := &Diff{
		Admin: []*models.DiffAdmin{diffAdmin},
	}
	_, err = gen.ApplyDiff(diff1)
	assert.NoError(t, err)
	diff1Merkleroot := gen.GetMerkleRoot()
	assert.NotEqual(t, diff1Merkleroot, snapshotMerkleroot)

	diff1Clone := &Diff{
		Admin: []*models.DiffAdmin{diffAdmin},
	}
	_, err = gen.ApplyDiff(diff1Clone)
	assert.NoError(t, err)
	diff1CloneMerkleroot := gen.GetMerkleRoot()
	assert.Equal(t, diff1Merkleroot, diff1CloneMerkleroot)

	diff2 := &Diff{
		Quarantine: []*models.DiffQuarantine{diffQuarantine},
	}
	_, err = gen.ApplyDiff(diff2)
	assert.NoError(t, err)
	diff2Merkleroot := gen.GetMerkleRoot()
	assert.NotEqual(t, diff2Merkleroot, snapshotMerkleroot)
	assert.NotEqual(t, diff2Merkleroot, diff1Merkleroot)

	diff3 := &Diff{
		Quarantine: []*models.DiffQuarantine{diffQuarantineUpdate},
	}
	_, err = gen.ApplyDiff(diff3)
	assert.NoError(t, err)
	diff3Merkleroot := gen.GetMerkleRoot()
	assert.NotEqual(t, diff3Merkleroot, snapshotMerkleroot)
	assert.NotEqual(t, diff3Merkleroot, diff1Merkleroot)
	assert.NotEqual(t, diff3Merkleroot, diff2Merkleroot)
}

func TestApplySnapshotSameAsApplyDiffInSameOrder(t *testing.T) {
	expiresOn := time.Unix(0, 0).UTC()
	q1 := &model.Quarantine{
		TxHash:            "0x1c948c35e781f552f2f48008912555d8451e257b454bd81a7a7d1b224b5285ff",
		QuarantinedAt:     time.Unix(1719470440, 0).UTC(),
		ReleasedAt:        time.Unix(1719470555, 0).UTC(),
		ExpiresOn:         &expiresOn,
		ReleasedReason:    "Admin release",
		QuarantinedBy:     "detector",
		QuarantinedReason: "reason",
		ReleasedBy:        "0x4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97",
	}
	a1 := &model.Admin{Address: "0xbdA0CF32C6d22d3bC0F1E42abeC21e40519CfE32"}

	diffAddA1 := &Diff{Admin: []*straymodels.DiffAdmin{straymodels.NewDiffAdmin(straymodels.AddAction, a1)}}
	diffAddQ1 := &Diff{Quarantine: []*straymodels.DiffQuarantine{straymodels.NewDiffQuarantine(straymodels.AddAction, q1)}}

	// Create snapshot
	snapshotTime := time.Now().UTC().Add(5 * time.Second)
	snapshot := &Snapshot{
		Timestamp:  snapshotTime.Unix(),
		Admin:      []*model.Admin{a1},
		Quarantine: []*model.Quarantine{q1},
	}

	merkleRootGenerator := NewMerklerootGenerator()
	_, err := merkleRootGenerator.ApplySnapshot(snapshot)
	assert.NoError(t, err)
	merkleroot1 := merkleRootGenerator.GetMerkleRoot()

	merkleRootGenerator.Reset()

	_, err = merkleRootGenerator.ApplyDiff(diffAddA1)
	assert.NoError(t, err)
	_, err = merkleRootGenerator.ApplyDiff(diffAddQ1)
	assert.NoError(t, err)

	merkleroot2 := merkleRootGenerator.GetMerkleRoot()
	assert.Equal(t, merkleroot1, merkleroot2)
}
