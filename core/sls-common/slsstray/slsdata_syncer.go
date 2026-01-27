package slsstray

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/sqlitedialect"
	"github.com/uptrace/bun/driver/sqliteshim"
	common "github.com/zircuit-labs/l2-geth/common"
	"github.com/zircuit-labs/l2-geth/common/hexutil"
	model "github.com/zircuit-labs/l2-geth/core/sls-common/model"
	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/models"
	"github.com/zircuit-labs/l2-geth/log"
	"github.com/zircuit-labs/zkr-go-common/xerrors/stacktrace"
)

//go:generate go tool mockgen -source slsdata_syncer.go -destination s3_store_mock.go -package slsstray

const (
	// Metadata file key in S3
	MetadataKey    = "metadata.json.gz"
	MetadataBucket = "metadata"
	DiffBucket     = "diffs"
	SnapshotBucket = "snapshots"

	// SQLite database path
	DefaultDBPath = "database/sls_data.db" // sqlite path in ModeReplica
)

var (
	// Errors
	ErrS3ClientMissing            = errors.New("s3 client is nil")
	ErrRPCClientMissing           = errors.New("rpc client is nil")
	ErrUnexpectedLength           = errors.New("rpc response has incorrect length")
	ErrContractMerkleRootMismatch = errors.New("merkleroot mismatch between local and contract roots")
	ErrDBNotInitialized           = errors.New("db is nil")
	ErrShortContractMerkleRoot    = errors.New("merkle root from contract too short")
)

// MetadataFile represents the structure of the metadata JSON
type MetadataFile struct {
	LatestSnapshot SnapshotInfo `json:"latestSnapshot"`
	Diffs          []DiffInfo   `json:"diffs"`
}

type DiffInfo struct {
	Path       string `json:"path"`
	Timestamp  int64  `json:"timestamp"`
	MerkleRoot string `json:"merkleRoot"`
}

func (d *DiffInfo) GetS3Key() string {
	splitted := strings.Split(d.Path, "/")
	filename := splitted[len(splitted)-1]
	key := path.Join(DiffBucket, filename)
	return key
}

func (d *DiffInfo) GetFilename() string {
	splitted := strings.Split(d.Path, "/")
	filename := splitted[len(splitted)-1]
	return filename
}

// SnapshotInfo contains information about a snapshot
type SnapshotInfo struct {
	Path       string `json:"path"`
	Timestamp  int64  `json:"timestamp"`
	MerkleRoot string `json:"merkleRoot"`
}

func (s *SnapshotInfo) GetS3Key() string {
	splitted := strings.Split(s.Path, "/")
	filename := splitted[len(splitted)-1]
	key := path.Join(SnapshotBucket, filename)
	return key
}

func (s *SnapshotInfo) GetFilename() string {
	splitted := strings.Split(s.Path, "/")
	filename := splitted[len(splitted)-1]
	return filename
}

type SLSDataSyncer struct {
	s3Client           s3Store
	rpc                rpcClient
	db                 *bun.DB
	dbPath             string
	merklerootContract common.Address
	mu                 *sync.RWMutex
}

// SnapshotSync tracks sync history
type SnapshotSync struct {
	bun.BaseModel `bun:"table:snapshot_sync,alias:ss"`

	ID                int64     `bun:"id,pk,autoincrement"`
	SnapshotTimestamp time.Time `bun:"snapshot_timestamp,notnull"`
	SyncedAt          time.Time `bun:"synced_at,nullzero,notnull,default:current_timestamp"`
	AdminCount        int       `bun:"admin_count"`
	QuarantineCount   int       `bun:"quarantine_count"`
	MerkleRoot        string    `bun:"merkle_root"`
}

type rpcClient interface {
	CallContext(ctx context.Context, result any, method string, args ...any) error
}

// s3Store defines the interface for S3 operations
// method signatures from BlobStore struct zkr-go-common/blob/main/stores/s3/blobstore.go
type s3Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Upload(ctx context.Context, key string, data []byte) error
	Exists(ctx context.Context, key string) error
	GetAllList(ctx context.Context) ([]string, error)
	Delete(ctx context.Context, key string) error
	SetBucket(bucket string)
	GetBucket() string
}

// NewSLSDataSyncer constructs a new syncer with the given S3 client and DB path.
func NewSLSDataSyncer(s3Client s3Store, dbPath string, rpc rpcClient, address common.Address) *SLSDataSyncer {
	if dbPath == "" {
		dbPath = DefaultDBPath
	}
	return &SLSDataSyncer{s3Client: s3Client, dbPath: dbPath, mu: new(sync.RWMutex), rpc: rpc, merklerootContract: address}
}

// SyncSLSData initializes the SQLite database and restores the latest snapshot from S3.
func (s *SLSDataSyncer) SyncSLSData(ctx context.Context) error {
	if s.s3Client == nil {
		return stacktrace.Wrap(fmt.Errorf("s3 client is nil"))
	}

	// Initialize SQLite database
	if err := s.initSQLite(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to initialize SQLite: %w", err))
	}

	// Download and restore the latest snapshot to local sqlite database
	if err := s.restoreLatestSnapshot(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to download and restore snapshot: %w", err))
	}

	return nil
}

// GetLatestMetadata downloads and decompresses the metadata file from S3.
func (s *SLSDataSyncer) GetLatestMetadata(ctx context.Context) (*MetadataFile, error) {
	meta, err := fetchGzipJSON[MetadataFile](ctx, s.s3Client, MetadataKey, "metadata")
	if err != nil {
		return nil, err
	}
	if meta.LatestSnapshot.Path == "" {
		return nil, stacktrace.Wrap(fmt.Errorf("metadata missing latestSnapshot.path"))
	}
	return meta, nil
}

// restoreLatestSnapshot fetches metadata, downloads the referenced snapshot, and stores it in SQLite.
func (s *SLSDataSyncer) restoreLatestSnapshot(ctx context.Context) error {
	metadata, err := s.GetLatestMetadata(ctx)
	if err != nil {
		return stacktrace.Wrap(err)
	}

	snapShot, err := fetchGzipJSON[Snapshot](ctx, s.s3Client, metadata.LatestSnapshot.Path, "snapshot")
	if err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to fetch snapshot data from s3: %w", err))
	}

	// Store the data in SQLite
	if err := s.storeSnapshotData(ctx, snapShot, metadata.LatestSnapshot.MerkleRoot); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to store snapshot data: %w", err))
	}
	log.Info("Successfully synced snapshot", "path", metadata.LatestSnapshot.Path, "timestamp", snapShot.Timestamp, "admins", len(snapShot.Admin), "quarantines", len(snapShot.Quarantine))

	return nil
}

// initSQLite opens/creates the SQLite database and ensures the required schema exists.
func (s *SLSDataSyncer) initSQLite(ctx context.Context) error {
	// Make sure the directory exists before opening SQLite
	if err := os.MkdirAll(filepath.Dir(s.dbPath), 0o755); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to create SLS DB directory: %v", err))
	}

	sqldb, err := sql.Open(sqliteshim.ShimName, s.dbPath)
	if err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to open SQLite database: %w", err))
	}
	s.db = bun.NewDB(sqldb, sqlitedialect.New())

	if err := s.createTables(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to create tables: %w", err))
	}

	return nil
}

// createTables creates the admin, quarantine, and snapshot_sync tables (and their indexes) if they don't exist.
func (s *SLSDataSyncer) createTables(ctx context.Context) error {
	adminModel := (*model.Admin)(nil)
	quarantineModel := (*model.Quarantine)(nil)

	// Create admin table without schema
	if _, err := s.db.NewCreateTable().
		Model(adminModel).
		ModelTableExpr("admin"). // Override table name for SQLite
		IfNotExists().
		Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to create admin table: %w", err))
	}

	// Create quarantine table without schema
	if _, err := s.db.NewCreateTable().
		Model(quarantineModel).
		ModelTableExpr("quarantine"). // Override table name for SQLite
		IfNotExists().
		Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to create quarantine table: %w", err))
	}

	if _, err := s.db.NewCreateTable().
		Model((*SnapshotSync)(nil)).
		IfNotExists().
		Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to create snapshot_sync table: %w", err))
	}

	indexes := []struct {
		table  string
		column string
	}{
		{"quarantine", "tx_hash"},
		{"admin", "address"},
	}

	for _, idx := range indexes {
		if _, err := s.db.NewCreateIndex().
			Table(idx.table).
			IfNotExists().
			Index(fmt.Sprintf("idx_%s_%s", idx.table, idx.column)).
			Column(idx.column).
			Exec(ctx); err != nil {
			return stacktrace.Wrap(fmt.Errorf("failed to create index on %s.%s: %w", idx.table, idx.column, err))
		}
	}

	return nil
}

// storeSnapshotData inserts the snapshot’s quarantine/admin rows and records a SnapshotSync entry.
func (s *SLSDataSyncer) storeSnapshotData(ctx context.Context, snapshot *Snapshot, merkleRoot string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to begin transaction: %w", err))
	}
	defer tx.Rollback()

	if len(snapshot.Quarantine) > 0 {
		// Override table name for SQLite
		if _, err := tx.NewInsert().Model(&snapshot.Quarantine).ModelTableExpr("quarantine").Exec(ctx); err != nil {
			return stacktrace.Wrap(fmt.Errorf("failed to insert: %w", err))
		}
	}

	if len(snapshot.Admin) > 0 {
		// Override table name for SQLite
		if _, err := tx.NewInsert().Model(&snapshot.Admin).ModelTableExpr("admin").Exec(ctx); err != nil {
			return stacktrace.Wrap(fmt.Errorf("failed to insert: %w", err))
		}
	}

	// Record the sync
	syncRecord := &SnapshotSync{
		SnapshotTimestamp: time.Unix(snapshot.Timestamp, 0),
		AdminCount:        len(snapshot.Admin),
		QuarantineCount:   len(snapshot.Quarantine),
		MerkleRoot:        merkleRoot,
	}

	if _, err := tx.NewInsert().Model(syncRecord).Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to record sync: %w", err))
	}

	// Commit the transaction
	if err := tx.Commit(); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to commit transaction: %w", err))
	}

	return nil
}

// loadSnapshotSync loads the latest snapshot sync record
func (s *SLSDataSyncer) loadSnapshotSync(ctx context.Context) (*SnapshotSync, error) {
	// Fetch latest SnapshotSync
	syncRecord := new(SnapshotSync)
	err := s.db.NewSelect().
		Model(syncRecord).
		Order("snapshot_timestamp DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return nil, stacktrace.Wrap(fmt.Errorf("failed to load latest snapshot sync: %w", err))
	}
	return syncRecord, nil
}

// loadSnapshotData loads the latest snapshot from sqlite and validates row counts
// merkleroot validation should happen at object (e.g. stray) with access to merkleroot generator
func (s *SLSDataSyncer) loadSnapshotData(ctx context.Context) (*Snapshot, *SnapshotSync, error) {
	// Fetch latest SnapshotSync
	syncRecord := new(SnapshotSync)
	err := s.db.NewSelect().
		Model(syncRecord).
		Order("snapshot_timestamp DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return nil, nil, stacktrace.Wrap(fmt.Errorf("failed to load latest snapshot sync: %w", err))
	}

	// Load admin table
	admin := make([]*model.Admin, 0, syncRecord.AdminCount)
	if syncRecord.AdminCount > 0 {
		err := s.db.NewRaw(`SELECT * FROM admin`).Scan(ctx, &admin)
		if err != nil {
			return nil, nil, stacktrace.Wrap(fmt.Errorf("failed to load admin rows: %w", err))
		}
	}

	// Load quarantine table
	quarantine := make([]*model.Quarantine, 0, syncRecord.QuarantineCount)
	if syncRecord.QuarantineCount > 0 {
		err := s.db.NewRaw(`SELECT * FROM quarantine`).Scan(ctx, &quarantine)
		if err != nil {
			return nil, nil, stacktrace.Wrap(fmt.Errorf("failed to load quarantine rows: %w", err))
		}
	}

	// Validate counts
	if len(admin) != syncRecord.AdminCount {
		err = fmt.Errorf(
			"admin row count mismatch: expected %d, got %d",
			syncRecord.AdminCount,
			len(admin),
		)
		return nil, nil, stacktrace.Wrap(err)
	}

	if len(quarantine) != syncRecord.QuarantineCount {
		err = fmt.Errorf(
			"quarantine row count mismatch: expected %d, got %d",
			syncRecord.QuarantineCount,
			len(quarantine),
		)
		return nil, nil, stacktrace.Wrap(err)
	}

	// Reconstruct snapshot
	snapshot := &Snapshot{
		Timestamp:  syncRecord.SnapshotTimestamp.Unix(),
		Admin:      admin,
		Quarantine: quarantine,
	}

	return snapshot, syncRecord, nil
}

// cleanSnapshotData removes all snapshot data from sqlite
func (s *SLSDataSyncer) cleanSnapshotData(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to begin transaction: %w", err))
	}
	defer tx.Rollback()

	// clear quarantine table
	if _, err = tx.NewRaw(`DELETE FROM quarantine`).Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to delete quarantine entries: %w", err))
	}
	// clear admin table
	if _, err = tx.NewRaw(`DELETE FROM admin`).Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to delete admin entries: %w", err))
	}
	// clear snapshot_sync table
	if _, err = tx.NewRaw(`DELETE FROM snapshot_sync`).Exec(ctx); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to delete snapshot_sync entries: %w", err))
	}

	if err := tx.Commit(); err != nil {
		return stacktrace.Wrap(fmt.Errorf("failed to commit transaction: %w", err))
	}

	return nil
}

// diffAdminExists checks if an admin already exists
func (s *SLSDataSyncer) diffAdminExists(ctx context.Context, address string) (bool, error) {
	var exists bool
	err := s.db.NewRaw(`SELECT EXISTS (SELECT 1 FROM admin WHERE address = ?)`, address).Scan(ctx, &exists)
	if err != nil {
		return false, stacktrace.Wrap(err)
	}
	return exists, nil
}

// diffQuarantineExists checks if an quarantine already exists
func (s *SLSDataSyncer) diffQuarantineExists(ctx context.Context, txHash string) (bool, error) {
	var exists bool
	err := s.db.NewRaw(`SELECT EXISTS (SELECT 1 FROM quarantine WHERE tx_hash = ?)`, txHash).Scan(ctx, &exists)
	if err != nil {
		return false, stacktrace.Wrap(err)
	}
	return exists, nil
}

// storeDiffData updates the local diff state in sqlite
func (s *SLSDataSyncer) storeDiffData(ctx context.Context, diff *Diff) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stacktrace.Wrap(err)
	}
	defer tx.Rollback()

	// Process admins
	for _, diffAdmin := range diff.Admin {
		admin := diffAdmin.ToModelData()

		// Setting time allows querying admin table based on timestamps
		// DiffAdmin per default has no timestamp
		t := time.Unix(diff.Timestamp, 0)
		admin.CreatedAt = &t

		// Check if entry exists
		exists, err := s.diffAdminExists(ctx, admin.GetIdentifier())
		if err != nil {
			return stacktrace.Wrap(err)
		}

		switch diffAdmin.GetAction() {
		case models.AddAction:
			// Insert only if not exists
			if exists {
				return stacktrace.Wrap(models.ErrAddAdmin)
			}
			// Perform new insert
			if _, err := tx.NewInsert().Model(admin).ModelTableExpr("admin").Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		case models.UpdateAction:
			if !exists {
				return stacktrace.Wrap(models.ErrUpdateAdmin)
			}
			// Perform update
			if _, err := tx.NewUpdate().Model(admin).ModelTableExpr("admin").Where("address = ?", admin.Address).Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		case models.RemoveAction:
			if !exists {
				return stacktrace.Wrap(models.ErrRemoveAdmin)
			}
			// Perform delete
			if _, err := tx.NewDelete().Model((*model.Admin)(nil)).ModelTableExpr("admin").Where("address = ?", admin.Address).Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		default:
			return stacktrace.Wrap(models.ErrActionNotFound)
		}
	}

	// Process quarantines
	for _, diffQuarantine := range diff.Quarantine {
		quarantine := diffQuarantine.ToModelData()

		// DiffQuarantine data contains quarantined_at timestamp

		// Check if entry exists
		exists, err := s.diffQuarantineExists(ctx, quarantine.GetIdentifier())
		if err != nil {
			return stacktrace.Wrap(err)
		}

		switch diffQuarantine.GetAction() {
		case models.AddAction:
			// Insert only if not exists
			if exists {
				return stacktrace.Wrap(models.ErrAddQuarantine)
			}
			// Perform new insert
			if _, err := tx.NewInsert().Model(quarantine).ModelTableExpr("quarantine").Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		case models.UpdateAction:
			if !exists {
				return stacktrace.Wrap(models.ErrUpdateQuarantine)
			}
			// Perform update
			if _, err := tx.NewUpdate().Model(quarantine).ModelTableExpr("quarantine").Where("tx_hash = ?", quarantine.TxHash).Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		case models.RemoveAction:
			if !exists {
				return stacktrace.Wrap(models.ErrRemoveQuarantine)
			}
			// Perform delete
			if _, err := tx.NewDelete().Model((*model.Quarantine)(nil)).ModelTableExpr("quarantine").Where("tx_hash = ?", quarantine.TxHash).Exec(ctx); err != nil {
				return stacktrace.Wrap(err)
			}

		default:
			return stacktrace.Wrap(models.ErrActionNotFound)
		}
	}

	if err := tx.Commit(); err != nil {
		return stacktrace.Wrap(err)
	}

	return nil
}

// loadDiffData loads a diff data from sqlite
// returns diff data after timestamp or all when timestamp is nil
func (s *SLSDataSyncer) loadDiffData(ctx context.Context, timestamp *time.Time) (*Diff, error) {
	admins := []*model.Admin{}
	quarantines := []*model.Quarantine{}
	var err error

	if timestamp == nil {
		err = s.db.NewRaw(`SELECT * FROM admin`).Scan(ctx, &admins)
		if err != nil {
			return nil, stacktrace.Wrap(fmt.Errorf("failed to load local admin rows: %w", err))
		}
		err = s.db.NewRaw(`SELECT * FROM quarantine`).Scan(ctx, &quarantines)
		if err != nil {
			return nil, stacktrace.Wrap(fmt.Errorf("failed to load local quarantine rows: %w", err))
		}
	} else {
		err = s.db.NewRaw(`SELECT * FROM admin WHERE created_on > ?`, timestamp).Scan(ctx, &admins)
		if err != nil {
			return nil, stacktrace.Wrap(fmt.Errorf("failed to load local admin rows: %w", err))
		}
		err = s.db.NewRaw(`SELECT * FROM quarantine WHERE quarantined_at > ?`, timestamp).Scan(ctx, &quarantines)
		if err != nil {
			return nil, stacktrace.Wrap(fmt.Errorf("failed to load local quarantine rows: %w", err))
		}
	}

	diff := &Diff{}
	for _, a := range admins {
		diff.Admin = append(diff.Admin, models.NewDiffAdmin(models.AddAction, a))
	}

	for _, q := range quarantines {
		diff.Quarantine = append(diff.Quarantine, models.NewDiffQuarantine(models.AddAction, q))
	}

	return diff, nil
}

// cleanDiffData cleans diffs from sqlite
func (s *SLSDataSyncer) cleanDiffData(ctx context.Context) error {
	var err error
	_, err = s.db.NewRaw(`DELETE FROM admin`).Exec(ctx)
	if err != nil {
		return stacktrace.Wrap(err)
	}
	_, err = s.db.NewRaw(`DELETE FROM quarantine`).Exec(ctx)
	if err != nil {
		return stacktrace.Wrap(err)
	}
	return nil
}

func (s *SLSDataSyncer) closeDB() {
	if s.db != nil {
		s.db.Close()
	}
}

// fetchGzipJSON downloads a gzipped JSON object from S3, decompresses it, and unmarshals into T.
func fetchGzipJSON[T any](ctx context.Context, s3 s3Store, key, itemName string) (*T, error) {
	b, err := s3.Get(ctx, key)
	if err != nil {
		return nil, stacktrace.Wrap(fmt.Errorf("failed to download %s from S3: %w", itemName, err))
	}

	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, stacktrace.Wrap(fmt.Errorf("failed to create gzip reader: %w", err))
	}
	defer gr.Close()
	raw, err := io.ReadAll(gr)
	if err != nil {
		return nil, stacktrace.Wrap(fmt.Errorf("failed to read %s gzip stream: %w", itemName, err))
	}

	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, stacktrace.Wrap(fmt.Errorf("failed to decode %s JSON: %w", itemName, err))
	}
	return &out, nil
}

// uploadGzipJSON uploads a compressed go struct to S3.
func uploadGzipJSON[T any](ctx context.Context, logger log.Logger, s3 s3Store, gostruct *T, key string) error {
	compressed, err := structToGzipJSON(gostruct)
	if err != nil {
		logger.Error("Cannot compress go struct", "key", key, "err", err)
		return stacktrace.Wrap(err)
	}
	err = s3.Upload(ctx, key, compressed)
	if err != nil {
		logger.Error("Cannot upload stray object to S3", "key", key, "err", err)
	}
	return stacktrace.Wrap(err)
}

// structToGzipJSON marshals the struct T into JSON and compresses the JSON as gzip.
func structToGzipJSON[T any](gostruct *T) ([]byte, error) {
	// marshal struct into JSON
	jsonBytes, err := json.MarshalIndent(gostruct, "", "  ")
	if err != nil {
		return nil, stacktrace.Wrap(err)
	}

	// buffer to hold compressed data
	var buf bytes.Buffer

	// gzip writer around that buffer
	gz := gzip.NewWriter(&buf)

	// write JSON into the gzip writer
	if _, err := gz.Write(jsonBytes); err != nil {
		gz.Close()
		return nil, stacktrace.Wrap(err)
	}

	// close gzip writer to flush remaining data
	if err := gz.Close(); err != nil {
		return nil, stacktrace.Wrap(err)
	}

	// return compressed bytes
	return buf.Bytes(), nil
}

// IncrementalSync brings local state of quarantine and admin data up to date by applying diffs
func (s *SLSDataSyncer) IncrementalDiffSync(ctx context.Context, metadata MetadataFile, merkleRootGenerator MerkleRootGenerator) error {
	if s.s3Client == nil {
		return stacktrace.Wrap(ErrS3ClientMissing)
	}
	if s.rpc == nil {
		return stacktrace.Wrap(ErrRPCClientMissing)
	}
	if s.db == nil {
		return stacktrace.Wrap(ErrDBNotInitialized)
	}

	// Fetch entire local state
	diff, err := s.loadDiffData(ctx, nil)
	if err != nil {
		return stacktrace.Wrap(err)
	}

	// Compute local merkle root state
	merkleRootGenerator.Reset()
	_, err = merkleRootGenerator.ApplyDiff(diff)
	if err != nil {
		return stacktrace.Wrap(err)
	}

	// Fetch diffs with timestamps > snapshot.timestamp
	// Loop backwards such that merkle root state is updated in correct order
	for i := len(metadata.Diffs) - 1; i >= 0; i-- {
		diffInfo := metadata.Diffs[i]

		if diffInfo.Timestamp > metadata.LatestSnapshot.Timestamp {
			diff, err := fetchGzipJSON[Diff](ctx, s.s3Client, diffInfo.GetS3Key(), diffInfo.GetFilename())
			if err != nil {
				return stacktrace.Wrap(err)
			}

			// Check if diff exists locally, if not - store
			err = s.storeDiffData(ctx, diff)
			if err == nil {
				_, err = merkleRootGenerator.ApplyDiff(diff)
				if err != nil {
					return stacktrace.Wrap(err)
				}
			}
			if err != nil && !models.IsDiffError(err) {
				return stacktrace.Wrap(err)
			}
		}
	}

	// Verify locally computed merkleroot against latest contract merkleroot
	finalMerkleRoot := merkleRootGenerator.GetMerkleRoot()
	contractMerkleRoot, err := s.getContractMerkleRoot(ctx)
	if err != nil {
		return stacktrace.Wrap(err)
	}

	if len(contractMerkleRoot) < 2 {
		return stacktrace.Wrap(ErrShortContractMerkleRoot)
	}
	if finalMerkleRoot != contractMerkleRoot[2:] {
		return stacktrace.Wrap(ErrContractMerkleRootMismatch)
	}

	return nil
}

func (s *SLSDataSyncer) getContractMerkleRoot(ctx context.Context) (string, error) {
	params := map[string]any{
		"to":   s.merklerootContract.Hex(),
		"data": hexutil.Bytes(hexutil.MustDecode("0x49590657")), // 0x49590657 = cast sig "getMerkleRoot()"
	}
	var result string
	err := s.rpc.CallContext(ctx, &result, "eth_call", params, "latest") // call against latest block
	if err != nil {
		return "", stacktrace.Wrap(err)
	}

	bs := common.Hex2Bytes(result)
	if len(bs) != 32 {
		return "", stacktrace.Wrap(ErrUnexpectedLength)
	}

	var merkleRoot common.Hash
	copy(merkleRoot[:], bs)

	return merkleRoot.Hex(), nil
}
