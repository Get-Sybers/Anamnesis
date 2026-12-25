package carmodel

import (
	"sort"
	"testing"
)

// The model is Byakugan's, imported at a pinned version: it says which schema
// it was generated from, and this producer keeps each object's properties in
// alphabetical order, which is the order of the store's columns.
func TestModelIsThePinnedModule(t *testing.T) {
	if Version() == "" {
		t.Error("Version: the imported model does not say which schema it is of")
	}
	for _, name := range Objects() {
		if fields := Fields(name); !sort.StringsAreSorted(fields) {
			t.Errorf("%s: properties are not in alphabetical order: %v", name, fields)
		}
		if len(Actions(name)) == 0 {
			t.Errorf("%s: no actions", name)
		}
	}
}

// Port of test_car_pipeline.py::test_model_is_authoritative_13_objects.
func TestModelIsAuthoritative13Objects(t *testing.T) {
	m := Load()
	if len(m.Names) != 13 {
		t.Fatalf("want 13 objects, got %d: %v", len(m.Names), m.Names)
	}
	for _, o := range []string{"authentication", "email", "http", "socket"} {
		if _, ok := m.Objs[o]; !ok {
			t.Errorf("missing object %q", o)
		}
	}
	pf := FieldSet("process")
	for _, f := range []string{"guid", "parent_guid", "target_guid"} {
		if !pf[f] {
			t.Errorf("process missing field %q", f)
		}
	}
	all := map[string]bool{}
	for _, f := range AllFields() {
		all[f] = true
	}
	for _, f := range Fields("flow") {
		if !all[f] {
			t.Errorf("AllFields missing flow field %q", f)
		}
	}
}

// What a row inherits from its process is written with Byakugan's relationship
// rules. Each name has to be one a process has here, or nothing is inherited.
func TestInheritedFromOwnerIsAProcessProperty(t *testing.T) {
	fields, inherited := FieldSet("process"), InheritedFromOwner()
	if len(inherited) == 0 {
		t.Error("the imported model does not say what a row inherits")
	}
	for _, f := range inherited {
		if !fields[f] {
			t.Errorf("a process has no property %q to inherit", f)
		}
	}
}
