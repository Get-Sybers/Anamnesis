// Package carmodel is the CAR data model this producer conforms to: the 13 CAR
// objects, each with its properties and its actions, and the shape of the
// car.db it writes them to.
//
// The model is Byakugan's. It is written once, in the schema in the Byakugan
// repository, and generated from it into the Go module this package imports
// (github.com/Get-Sybers/Byakugan/go/carmodel) at the version go.mod pins.
// Nothing is copied here: a model refresh is a raise of that pin, and this
// package cannot drift from the model of the version it pins.
//
// The store's table schemas and the wide timeline's property superset both
// derive from here. An object's properties are given in alphabetical order,
// which is the order of this producer's table columns and CSV columns; the
// objects and each object's actions are in the model's order.
package carmodel

import (
	"sort"
	"sync"

	model "github.com/Get-Sybers/Byakugan/go/carmodel"
)

// Object is one CAR object's canonical property and action names.
type Object struct {
	Fields  []string
	Actions []string
}

// Model is the CAR data model, keeping object order.
type Model struct {
	Names []string          // objects in model order
	Objs  map[string]Object // name -> object
}

var (
	once   sync.Once
	cached *Model
)

// Load returns the CAR data model (read once from the imported module).
func Load() *Model {
	once.Do(func() {
		names := model.Objects()
		m := &Model{Names: names, Objs: make(map[string]Object, len(names))}
		for _, name := range names {
			fields := model.Fields(name)
			sort.Strings(fields)
			m.Objs[name] = Object{Fields: fields, Actions: model.Actions(name)}
		}
		cached = m
	})
	return cached
}

// Version is the version of Byakugan's schema the model was generated from.
func Version() string { return model.Version() }

// Fields returns the canonical property names of one CAR object.
func Fields(obj string) []string { return Load().Objs[obj].Fields }

// Actions returns the canonical actions of one CAR object.
func Actions(obj string) []string { return Load().Objs[obj].Actions }

// FieldSet returns the object's fields as a set for membership tests.
func FieldSet(obj string) map[string]bool {
	fs := Load().Objs[obj].Fields
	s := make(map[string]bool, len(fs))
	for _, f := range fs {
		s[f] = true
	}
	return s
}

// AllFields returns the sorted union of every object's properties — the wide
// timeline's property superset.
func AllFields() []string {
	seen := map[string]bool{}
	for _, spec := range Load().Objs {
		for _, f := range spec.Fields {
			seen[f] = true
		}
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Objects returns the object names in model order.
func Objects() []string { return Load().Names }

// InheritedFromOwner returns the properties a row takes from the process it is
// linked to, where its object has them and its own are empty.
func InheritedFromOwner() []string { return model.InheritedFromOwner() }

// ServiceAccounts returns the accounts that Windows runs its own services under:
// the name a row's `user` has for each, by its SID.
func ServiceAccounts() map[string]string { return model.ServiceAccounts() }

// StoreKey returns the key of a row in an object's table of a car.db.
func StoreKey() string { return model.CarDBKey() }

// StoreHeader returns the columns every object's table of a car.db has after
// the key, before the object's own properties. Byakugan's reader takes the same
// list from the same schema.
func StoreHeader() []string { return model.CarDBHeader() }

// StoreTable returns the columns of the named table of a car.db that is not an
// object's, or nil if the model has no such table.
func StoreTable(name string) []string { return model.CarDBTable(name) }
