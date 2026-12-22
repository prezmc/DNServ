package store

import "github.com/prezmc/dnserv/internal/config"

// MovedLists maps a blocklist address that DNServ once offered to the
// address that replaced it. Saved lists and group picks are switched over
// whenever the state is loaded or changed, so every server makes the same
// switch without a new command.
var MovedLists = map[string]string{
	// Perflyst's AdGuard version stopped getting new domains; the hosts
	// version has them (Smart TV tracking category).
	"https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt": "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",
}

// moveLists switches moved list addresses in the saved settings and in
// groups that choose their own lists. A list already saved under the new
// address keeps its own entry and the old one is dropped.
func (st *State) moveLists() {
	for _, l := range []*[]config.ListConfig{st.Settings.Lists, st.Settings.Allowlists} {
		if l != nil {
			*l = moveListConfigs(*l)
		}
	}
	for _, g := range st.Groups {
		if g != nil && len(g.Lists) > 0 {
			g.Lists = moveURLs(g.Lists)
		}
	}
}

func moveListConfigs(in []config.ListConfig) []config.ListConfig {
	moved := false
	for _, l := range in {
		if _, ok := MovedLists[l.URL]; ok {
			moved = true
			break
		}
	}
	if !moved {
		return in
	}
	has := map[string]bool{}
	for _, l := range in {
		has[l.URL] = true
	}
	out := make([]config.ListConfig, 0, len(in))
	for _, l := range in {
		if to, ok := MovedLists[l.URL]; ok {
			if has[to] {
				continue
			}
			has[to] = true
			l.URL = to
		}
		out = append(out, l)
	}
	return out
}

func moveURLs(in []string) []string {
	moved := false
	for _, u := range in {
		if _, ok := MovedLists[u]; ok {
			moved = true
			break
		}
	}
	if !moved {
		return in
	}
	has := map[string]bool{}
	for _, u := range in {
		has[u] = true
	}
	out := make([]string, 0, len(in))
	for _, u := range in {
		if to, ok := MovedLists[u]; ok {
			if has[to] {
				continue
			}
			has[to] = true
			u = to
		}
		out = append(out, u)
	}
	return out
}
