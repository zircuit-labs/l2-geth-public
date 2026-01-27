package slsstray

import (
	"errors"
	"time"

	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	"github.com/zircuit-labs/zkr-go-common/xerrors/stacktrace"
)

var (
	ErrNoSnapshot         = errors.New("snapshot is nil")
	ErrNoDiff             = errors.New("diff is nil")
	ErrAdminNotFound      = errors.New("admin does not exist")
	ErrQuarantineNotFound = errors.New("quarantine does not exist")
)

//go:generate go tool mockgen -source merkleroot_generator.go -destination mock_merkleroot_generator.go -package slsstray

type Hasher[T any] interface {
	Write(T) error
	Reset()
	Get() []byte
	String() string
	HashFromIndex(data []T, start int) error
}

type Merger[S any, D any] interface {
	Merge(state []S, diff []D) ([]S, int, error)
}

type MerkleRootGenerator struct {
	state            *Snapshot
	adminHasher      Hasher[*model.Admin]      // hasher over admin data
	quarantineHasher Hasher[*model.Quarantine] // hasher over quarantine data
	adminMerger      Merger[*model.Admin, *models.DiffAdmin]
	quarantineMerger Merger[*model.Quarantine, *models.DiffQuarantine]
	rootHasher       Hasher[[]byte]
	rootHash         string // hex-encoded root
}

func NewMerklerootGenerator() *MerkleRootGenerator {
	return &MerkleRootGenerator{
		adminHasher:      merkleroot.NewHasher[*model.Admin](),
		quarantineHasher: merkleroot.NewHasher[*model.Quarantine](),
		adminMerger:      merkleroot.NewMerger[*model.Admin, *models.DiffAdmin](),
		quarantineMerger: merkleroot.NewMerger[*model.Quarantine, *models.DiffQuarantine](),
		rootHasher:       merkleroot.NewHasher[[]byte](),
		state:            &Snapshot{},
	}
}

func (g *MerkleRootGenerator) GetMerkleRoot() string {
	return g.rootHash
}

func (g *MerkleRootGenerator) Reset() {
	g.state = &Snapshot{}
	g.adminHasher.Reset()
	g.quarantineHasher.Reset()
	g.rootHasher.Reset()
	g.rootHash = ""
}

func (g *MerkleRootGenerator) ApplySnapshot(snapshot *Snapshot) (int64, error) {
	if snapshot == nil {
		return 0, stacktrace.Wrap(ErrNoSnapshot)
	}

	g.Reset()
	g.state = snapshot
	start := time.Now()

	for _, a := range snapshot.Admin {
		if err := g.adminHasher.Write(a); err != nil {
			return 0, stacktrace.Wrap(err)
		}
	}
	for _, q := range snapshot.Quarantine {
		if err := g.quarantineHasher.Write(q); err != nil {
			return 0, stacktrace.Wrap(err)
		}
	}

	g.updateRoot()
	return time.Since(start).Milliseconds(), nil
}

func (g *MerkleRootGenerator) ApplyDiff(diff *Diff) (int64, error) {
	if diff == nil {
		return 0, stacktrace.Wrap(ErrNoDiff)
	}
	start := time.Now()

	// merge admin subtree state
	newAdminState, idx, err := g.adminMerger.Merge(g.state.Admin, diff.Admin)
	if err != nil {
		return 0, stacktrace.Wrap(err)
	}

	// check if something changed in the state (update, remove)
	// otherwise merge only added elements
	if idx == 0 || idx < len(g.state.Admin) {
		g.adminHasher.Reset()
		idx = 0
	}
	if err := g.adminHasher.HashFromIndex(newAdminState, idx); err != nil {
		return 0, stacktrace.Wrap(err)
	}

	// overwrite admin subtree state
	g.state.Admin = newAdminState

	// merge quarantine subtree state
	newQuarantineState, idx, err := g.quarantineMerger.Merge(g.state.Quarantine, diff.Quarantine)
	if err != nil {
		return 0, stacktrace.Wrap(err)
	}

	// check if something changed in the state (update, remove)
	if idx == 0 || idx < len(g.state.Quarantine) {
		g.quarantineHasher.Reset()
		idx = 0
	}
	if err := g.quarantineHasher.HashFromIndex(newQuarantineState, idx); err != nil {
		return 0, stacktrace.Wrap(err)
	}

	// overwrite quarantine subtree state
	g.state.Quarantine = newQuarantineState

	g.updateRoot()
	return time.Since(start).Milliseconds(), nil
}

func (g *MerkleRootGenerator) updateRoot() {
	g.rootHasher.Reset()
	g.rootHasher.Write(g.adminHasher.Get())
	g.rootHasher.Write(g.quarantineHasher.Get())
	g.rootHash = g.rootHasher.String()
}
