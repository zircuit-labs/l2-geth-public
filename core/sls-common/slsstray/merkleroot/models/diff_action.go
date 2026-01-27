package models

import "errors"

type DiffAction string

const (
	AddAction    DiffAction = "add"
	UpdateAction DiffAction = "update"
	RemoveAction DiffAction = "remove"
)

var (
	ErrActionNotFound = errors.New("unknown diff action")
)
