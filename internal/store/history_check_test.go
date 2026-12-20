package store

import "testing"

func TestCheckLeavesStateAlone(t *testing.T) {
	st := NewState()
	ok := NewCommand(OpGroupSave, "t", Group{ID: "g1", Name: "Kids"})
	bad := NewCommand(OpDeviceSave, "t", Device{ID: "d1", Name: "iPad", Addrs: []string{"192.168.1.5"}, Group: "missing"})
	if err := Check(st, []Command{ok, bad}); err == nil {
		t.Fatal("a device in a missing group passed")
	}
	if err := Check(st, []Command{ok, NewCommand(OpDeviceSave, "t", Device{ID: "d1", Name: "iPad", Addrs: []string{"192.168.1.5"}, Group: "g1"})}); err != nil {
		t.Fatal(err)
	}
	if len(st.Groups) != 0 || len(st.Devices) != 0 {
		t.Error("Check changed the state")
	}
}
