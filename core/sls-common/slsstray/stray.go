package slsstray

import (
	"context"
	"errors"
	"sync"

	slsCommon "github.com/zircuit-labs/l2-geth/core/sls-common"
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
	"github.com/zircuit-labs/zkr-go-common/xerrors/stacktrace"
	"golang.org/x/sync/errgroup"
)

//go:generate go tool mockgen -source stray.go -destination mock_stray.go -package slsstray

type StrayConfig struct {
	SnapshotIntervalLimit   int // every time updateCount hits snapshotIntervalLimit, a quarantine/admin snapshot is taken
	DiffGeneratorConfig     *DiffConfig
	MetadataGeneratorConfig *MetadataConfig
	SnapshotGeneratorConfig *SnapshotConfig
	RPCURL                  string // default http://localhost:9545
	MerkleRootContract      string // e.g. in devnet 0x8464135c8F25Da09e49BC8782676a84730C318bC
}

const (
	defaultSnapshotIntervalLimit = 3
)

var (
	ErrStrayModeConflict   = errors.New("cannot run stray in both sequencer mode and replica mode")
	ErrNoSnapshotGenerator = errors.New("no snapshot generator provided during stray object initialization")
	ErrNoDataSyncer        = errors.New("datasyncer cannot be nil")
)

type metadataGenerator interface {
	NewMetadata() error
	StoreInFS(metadata *MetadataFile, fname LocalStorageFileName) error
}

type diffGenerator interface {
	AddDiffQuarantines(quarantines []*model.Quarantine) error
	RemoveDiffQuarantines(txHashes []string) error
	AddDiffAdmins(admins []slsCommon.ListItem) error
	RemoveDiffAdmins(admins []slsCommon.ListItem) error
}

type snapshotGenerator interface {
	NewSnapshot(ctx context.Context) error
}

type Stray struct {
	mode   StrayMode
	mu     *sync.RWMutex
	config StrayConfig

	// internal counter incrementing every time admin or quarantine data changes. resets when it hits snapshotIntervalLimit
	counter int

	// generators
	snapshotGenerator snapshotGenerator
	diffGenerator     diffGenerator
	metadataGenerator metadataGenerator

	// storage
	dataSyncer *SLSDataSyncer
}

var stray *Stray

// NewStray has no inputs because we init the singleton in init()
// modify stray object state via methods
func NewStray() *Stray {
	return &Stray{
		mode:    ModeDisabled,
		mu:      new(sync.RWMutex),
		config:  StrayConfig{SnapshotIntervalLimit: defaultSnapshotIntervalLimit},
		counter: 0,
	}
}

// Initialize the stray object as global singleton (exists only once)
// reason: can take a reference of stray object in different pacakages without the need to pass it around
func init() {
	stray = NewStray()
}

// SetupStray attaches objects to the global stray instance and fails if storage is not set
func SetupStray(config StrayConfig, mode StrayMode, snapshotGenerator snapshotGenerator, metadataGenerator metadataGenerator, diffGenerator diffGenerator) (*Stray, error) {
	if mode == ModeUnknown {
		return nil, ErrStrayModeConflict
	}
	stray.mu.Lock()
	defer stray.mu.Unlock()
	stray.mode = mode

	// set config
	if config.SnapshotIntervalLimit <= 0 {
		config.SnapshotIntervalLimit = defaultSnapshotIntervalLimit
	}
	stray.config = config

	// set generators
	if stray.snapshotGenerator == nil && snapshotGenerator == nil {
		return nil, ErrNoSnapshotGenerator
	}
	if snapshotGenerator != nil {
		stray.snapshotGenerator = snapshotGenerator
	}
	if metadataGenerator != nil {
		stray.metadataGenerator = metadataGenerator
	}
	if diffGenerator != nil {
		stray.diffGenerator = diffGenerator
	}

	return stray, nil
}

// GetStray returns the global stray instance
func GetStray() *Stray {
	return stray
}

// SetDataSyncer adds a data syncer to the stray instance
func SetDataSyncer(dataSyncer *SLSDataSyncer) error {
	if dataSyncer == nil {
		return ErrNoDataSyncer
	}
	stray.dataSyncer = dataSyncer
	return nil
}

// RegisterAdminAddition triggers a diff and metadata update on admin changes
func (s *Stray) RegisterAdminAddition(ctx context.Context, admins []slsCommon.ListItem) error {
	return s.updateState(ctx, admins, true)
}

// RegisterAdminRemoval triggers a diff and metadata update on admin changes
func (s *Stray) RegisterAdminRemoval(ctx context.Context, admins []slsCommon.ListItem) error {
	return s.updateState(ctx, admins, false)
}

// RegisterQuarantineAddition triggers a diff and metadata update on quarantine changes
func (s *Stray) RegisterQuarantineAddition(ctx context.Context, quarantines []*model.Quarantine) error {
	return s.updateState(ctx, quarantines, false)
}

// RegisterQuarantineRemoval triggers a diff and metadata update on quarantine changes
func (s *Stray) RegisterQuarantineRemoval(ctx context.Context, txHashes []string) error {
	return s.updateState(ctx, txHashes, false)
}

// updateState wraps async goroutine calls with am error group
func (s *Stray) updateState(ctx context.Context, d any, add bool) error {
	// prevent update in replica mode
	if s.mode.IsReplica() {
		return nil
	}

	// newSnapshot bool indicates if snapshot interval has been hit
	newSnapshot := s.CheckCounter(ctx)

	g, gCtx := errgroup.WithContext(ctx)
	s.NewDiffAndMetadata(g, gCtx, d, add, newSnapshot)
	return waitOnGroupErrors(g)
}

// CheckCounter increments counter and may capture a new snapshot
func (s *Stray) CheckCounter(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counter += 1

	// check if count hits snapshotIntervalLimit
	if s.counter >= s.config.SnapshotIntervalLimit {
		// reset interval
		s.counter = 0

		return true
	}
	return false
}

// NewMetadata get latest snapshot and diffs to create a new metadata file
func (s *Stray) NewDiffAndMetadata(g *errgroup.Group, gCtx context.Context, data any, add, newSnapshot bool) {
	g.Go(func() error {
		select {
		case <-gCtx.Done(): // handle gCtx call
			return gCtx.Err()
		default:
			// create new diff
			var err error
			switch v := data.(type) {
			case []string:
				// v = txHashes
				err = s.diffGenerator.RemoveDiffQuarantines(v)
			case []*model.Quarantine:
				// v = quarantines
				err = s.diffGenerator.AddDiffQuarantines(v)
			case []slsCommon.ListItem:
				// v = admins
				if add {
					err = s.diffGenerator.AddDiffAdmins(v)
				} else {
					err = s.diffGenerator.RemoveDiffAdmins(v)
				}
			}
			if err != nil {
				// return because if no new diff is created, old metadata file contains latest state
				return stacktrace.Wrap(err)
			}

			if newSnapshot {
				// create new snapshot
				err := s.snapshotGenerator.NewSnapshot(gCtx)
				if err != nil {
					return stacktrace.Wrap(err)
				}
			}

			// update metadata file
			return s.metadataGenerator.NewMetadata()
		}
	})
}

// WaitOnGroupErrors collects errors and returns
func waitOnGroupErrors(g *errgroup.Group) error {
	if err := g.Wait(); err != nil {
		return stacktrace.Wrap(err)
	}
	return nil
}
