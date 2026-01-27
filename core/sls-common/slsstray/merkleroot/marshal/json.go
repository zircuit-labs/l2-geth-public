package marshal

import "encoding/json"

type JSON struct {}

func NewJSON() *JSON {
	return &JSON{}
}

func (* JSON) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}