package merkleroot

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/sha3"
)

type errMarshaler struct{}

func (e errMarshaler) Marshal(v any) ([]byte, error) {
	return nil, errors.New("marshal error")
}

func TestNewHasher(t *testing.T) {
	h := NewHasher[string]()
	assert.NotNil(t, h)
	assert.NotNil(t, h.hasher)
	assert.NotNil(t, h.m)
}

func TestHasherWrite_HappyPath(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	marshalerMock := NewMockmarshaler(ctrl)
	marshalerMock.EXPECT().Marshal("hello").Times(1).Return([]byte("hello"), nil)

	h := NewHasher[string]()
	h.m = marshalerMock

	err := h.Write("hello")
	assert.NoError(t, err)

	sum := h.Get()
	assert.NotZero(t, len(sum))
}

func TestHasherWrite_MarshalError(t *testing.T) {
	h := NewHasher[string]()
	h.m = errMarshaler{}

	err := h.Write("fail")
	assert.Error(t, err)
}

func TestHasherGetAndString(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	marshalerMock := NewMockmarshaler(ctrl)
	marshalerMock.EXPECT().Marshal("a").Times(1).Return([]byte("a"), nil)
	marshalerMock.EXPECT().Marshal("b").Times(1).Return([]byte("b"), nil)

	h := NewHasher[string]()
	h.m = marshalerMock

	err := h.Write("a")
	assert.NoError(t, err)
	err = h.Write("b")
	assert.NoError(t, err)

	raw := h.Get()
	str := h.String()

	// raw bytes not zero
	assert.NotZero(t, len(raw))
	// hey string not empty string
	assert.NotEqual(t, str, "")
}

func TestHasherReset(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	marshalerMock := NewMockmarshaler(ctrl)
	marshalerMock.EXPECT().Marshal("data").Times(1).Return([]byte("data"), nil)

	h := NewHasher[string]()
	h.m = marshalerMock

	err := h.Write("data")
	assert.NoError(t, err)
	before := h.Get()

	// calling reset
	h.Reset()
	after := h.Get()

	// expecting hashes have changed
	assert.NotEqual(t, before, after)

	fresh := sha3.NewLegacyKeccak256()
	// check fresh hash
	assert.Equal(t, after, fresh.Sum(nil))
}

func TestHasherHashFromIndex_HappyPath(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	marshalerMock := NewMockmarshaler(ctrl)
	marshalerMock.EXPECT().Marshal("a").Times(0)
	marshalerMock.EXPECT().Marshal("b").Times(1).Return([]byte("b"), nil)
	marshalerMock.EXPECT().Marshal("c").Times(1).Return([]byte("c"), nil)

	h := NewHasher[string]()
	h.m = marshalerMock

	data := []string{"a", "b", "c"}

	err := h.HashFromIndex(data, 1)
	assert.NoError(t, err)
	// expect that hash output is non-zero
	assert.NotZero(t, len(h.Get()))
}

func TestHasherHashFromIndex_ErrorPropagation(t *testing.T) {
	h := NewHasher[string]()
	h.m = errMarshaler{}

	data := []string{"a", "b", "c"}

	err := h.HashFromIndex(data, 0)
	assert.Error(t, err)
}

func TestHasherHashFromIndex_StartBeyondSlice(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	marshalerMock := NewMockmarshaler(ctrl)
	marshalerMock.EXPECT().Marshal("a").Times(0).Return([]byte("a"), nil)

	h := NewHasher[string]()
	h.m = marshalerMock

	data := []string{"a"}
	err := h.HashFromIndex(data, len(data))
	assert.NoError(t, err)

	// expecting empty hash
	assert.Equal(t, h.Get(), sha3.NewLegacyKeccak256().Sum(nil))
}
