package slsstray

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	slsCommon "github.com/zircuit-labs/l2-geth/core/sls-common"
	"github.com/zircuit-labs/l2-geth/core/sls-common/model"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	"github.com/zircuit-labs/zkr-go-common/xerrors/stacktrace"
)

type LocalStorageFileName string

const (
	defaultDiffPath = "/tmp/sls/diff"

	QuarantineFilename LocalStorageFileName = "quarantine"
	AdminFilename      LocalStorageFileName = "admin"
)

var (
	ErrNoDiffFound = errors.New("no diff found")
)

type DiffConfig struct {
	StoragePath string
}

type Diff struct {
	Timestamp  int64                    `json:"timestamp"`
	Admin      []*models.DiffAdmin      `json:"admin"`
	Quarantine []*models.DiffQuarantine `json:"quarantine"`
}

type DiffGenerator struct {
	mu      sync.RWMutex
	Config  *DiffConfig
	gzipper *GZipper
}

func NewDiffGenerator(config *DiffConfig) *DiffGenerator {

	if config == nil {
		config = &DiffConfig{}
	}
	if config.StoragePath == "" {
		config.StoragePath = defaultDiffPath
	}

	return &DiffGenerator{Config: config, gzipper: NewGZipper()}
}

// AddDiffQuarantines computes a diff which adds quarantines
func (dg *DiffGenerator) AddDiffQuarantines(quarantines []*model.Quarantine) error {
	diffQuarantine := []*models.DiffQuarantine{}
	for _, q := range quarantines {
		diffQuarantine = append(diffQuarantine, models.NewDiffQuarantine(models.AddAction, q))
	}
	diff := &Diff{Timestamp: time.Now().UTC().Unix(), Admin: []*models.DiffAdmin{}, Quarantine: diffQuarantine}

	return dg.StoreDiff(diff, QuarantineFilename)
}

// RemoveDiffQuarantines computes a diff which removes quarantines
func (dg *DiffGenerator) RemoveDiffQuarantines(txHashes []string) error {
	diffQuarantine := []*models.DiffQuarantine{}
	for _, h := range txHashes {
		diffQuarantine = append(diffQuarantine, models.NewDiffQuarantine(models.RemoveAction, &model.Quarantine{TxHash: h}))
	}
	diff := &Diff{Timestamp: time.Now().UTC().Unix(), Admin: []*models.DiffAdmin{}, Quarantine: diffQuarantine}

	return dg.StoreDiff(diff, QuarantineFilename)
}

// AddDiffAdmins computes a diff which adds admins
func (dg *DiffGenerator) AddDiffAdmins(admins []slsCommon.ListItem) error {
	diffAdmins := []*models.DiffAdmin{}
	for _, it := range admins {
		diffAdmins = append(diffAdmins, models.NewDiffAdmin(models.AddAction, &model.Admin{Address: it.Address.Hex()}))
	}
	diff := &Diff{Timestamp: time.Now().UTC().Unix(), Admin: diffAdmins, Quarantine: []*models.DiffQuarantine{}}

	return dg.StoreDiff(diff, AdminFilename)
}

// RemoveDiffAdmins computes a diff which removes admins
func (dg *DiffGenerator) RemoveDiffAdmins(admins []slsCommon.ListItem) error {
	diffAdmins := []*models.DiffAdmin{}
	for _, it := range admins {
		diffAdmins = append(diffAdmins, models.NewDiffAdmin(models.RemoveAction, &model.Admin{Address: it.Address.Hex()}))
	}
	diff := &Diff{Timestamp: time.Now().UTC().Unix(), Admin: diffAdmins, Quarantine: []*models.DiffQuarantine{}}

	return dg.StoreDiff(diff, AdminFilename)
}

// StoreDiff stores a diff in the file system
func (dg *DiffGenerator) StoreDiff(diff *Diff, fname LocalStorageFileName) error {
	dg.mu.RLock()
	defer dg.mu.RUnlock()

	path := dg.Config.StoragePath
	_, err := dg.gzipper.StoreGzipJson(diff, path, fname, time.Unix(diff.Timestamp, 0))
	if err != nil {
		return stacktrace.Wrap(err)
	}
	return err
}

// getLatestDiffs returns the limit number of diffs inside the folder with path folderPath
func getLatestDiffs(gzipper *GZipper, folderPath string, limit int, snapshotTime time.Time) ([]Diff, []DiffInfo, error) {
	var diffs []Diff
	var diffsMeta []DiffInfo

	// get timestamp directories
	entries, err := os.ReadDir(folderPath)
	if err != nil {
		return nil, nil, stacktrace.Wrap(err)
	}

	if len(entries) == 0 {
		return nil, nil, stacktrace.Wrap(ErrNoDiffFound)
	}

	// sort entries by timestamp
	sort.Slice(entries, func(i, j int) bool {
		ti, _ := strconv.ParseInt(entries[i].Name(), 10, 64)
		tj, _ := strconv.ParseInt(entries[j].Name(), 10, 64)
		return ti < tj
	})

	// Iterate backwards with limit
	count := 0
	for i := len(entries) - 1; i >= 0; i-- {
		subPath := filepath.Join(folderPath, entries[i].Name())

		// capture all diff files inside folder
		files, err := os.ReadDir(subPath)
		if err != nil {
			return nil, nil, stacktrace.Wrap(err)
		}

		// collect all diffs inside folder
		for _, entry := range files {

			path := filepath.Join(subPath, entry.Name())
			diffUncompressed, err := gzipper.OpenGzipJson(path)
			if err != nil {
				return nil, nil, stacktrace.Wrap(err)
			}
			var diff Diff
			if err := json.Unmarshal(diffUncompressed, &diff); err != nil {
				return nil, nil, stacktrace.Wrap(err)
			}

			// filter diffs after latest snapshot
			if diff.Timestamp >= snapshotTime.Unix() {

				// prepend element to keep order
				diffs = append([]Diff{diff}, diffs...)

				diffMeta := DiffInfo{Timestamp: diff.Timestamp, Path: path}
				diffsMeta = append([]DiffInfo{diffMeta}, diffsMeta...)

				// increment diff count
				count++
				if count >= limit {
					return diffs, diffsMeta, nil
				}
			}

		}
	}
	return diffs, diffsMeta, nil
}
