package store

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/prezmc/dnserv/internal/config"
)

const (
	oldTV = "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt"
	newTV = "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt"
)

func TestMoveLists(t *testing.T) {
	st := NewState()
	lists := []config.ListConfig{{Name: "A", URL: "https://a.example/a.txt", Enabled: true}, {Name: "Perflyst Smart TV", URL: oldTV, Enabled: false}}
	st.Settings.Lists = &lists
	st.Groups["g"] = &Group{ID: "g", ListMode: "choose", Lists: []string{oldTV, "https://a.example/a.txt"}}
	b, _ := json.Marshal(st)
	var loaded State
	if err := json.Unmarshal(b, &loaded); err != nil {
		t.Fatal(err)
	}
	loaded.fillMaps() // as on load and on every change
	got := *loaded.Settings.Lists
	if got[1].URL != newTV || got[1].Name != "Perflyst Smart TV" || got[1].Enabled {
		t.Fatalf("list not moved as is: %+v", got[1])
	}
	if !slices.Equal(loaded.Groups["g"].Lists, []string{newTV, "https://a.example/a.txt"}) {
		t.Fatalf("group lists: %v", loaded.Groups["g"].Lists)
	}

	// Both addresses saved: the new entry stays, the old one goes.
	both := []config.ListConfig{{Name: "old", URL: oldTV}, {Name: "new", URL: newTV, Enabled: true}}
	if out := moveListConfigs(both); len(out) != 1 || out[0].Name != "new" {
		t.Fatalf("got %+v", out)
	}
	if out := moveURLs([]string{newTV, oldTV}); !slices.Equal(out, []string{newTV}) {
		t.Fatalf("got %v", out)
	}
}

// A change that brings back the old address (restoring an older settings
// version, say) is moved before it's saved.
func TestMoveListsOnApply(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lists := []config.ListConfig{{Name: "TV", URL: oldTV, Enabled: true}}
	mustApply(t, s, OpSettingsUpdate, Settings{Lists: &lists})
	if got := (*s.State().Settings.Lists)[0].URL; got != newTV {
		t.Fatalf("saved %s", got)
	}
}
