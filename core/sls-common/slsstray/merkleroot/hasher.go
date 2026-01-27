package merkleroot

import (
	"encoding/hex"
	"hash"

	"github.com/zircuit-labs/l2-geth/core/sls-common/slsstray/merkleroot/marshal"
	"github.com/zircuit-labs/zkr-go-common/xerrors/stacktrace"
	"golang.org/x/crypto/sha3"
)

//go:generate go tool mockgen -source hasher.go -destination mock_hasher.go -package merkleroot

type marshaler interface {
	Marshal(v any) ([]byte, error)
}

type Hasher[T any] struct {
	hasher hash.Hash
	m      marshaler
}

func NewHasher[T any]() *Hasher[T] {
	return &Hasher[T]{hasher: sha3.NewLegacyKeccak256(), m: marshal.NewJSON()}
}

func (h *Hasher[T]) Write(a T) error {
	b, err := h.m.Marshal(a)
	if err != nil {
		return stacktrace.Wrap(err)
	}
	_, err = h.hasher.Write(b)
	if err != nil {
		return stacktrace.Wrap(err)
	}
	return nil
}

func (h *Hasher[T]) Reset() {
	h.hasher.Reset()
}

func (h *Hasher[T]) Get() []byte {
	return h.hasher.Sum(nil)
}

func (h *Hasher[T]) String() string {
	return hex.EncodeToString(h.Get())
}

func (h *Hasher[T]) HashFromIndex(data []T, start int) error {
	for i := start; i < len(data); i++ {
		if err := h.Write(data[i]); err != nil {
			return stacktrace.Wrap(err)
		}
	}
	return nil
}
