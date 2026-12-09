package update

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The neighbor-table helper (dnserv -neighbors) lets DNServ tell devices
// apart by hardware (MAC) address. It runs on the host's network, so it
// can read the host's neighbor table, with no privileges: every
// capability dropped, a read-only file system, no new privileges, and
// only the updater's volume mounted, where it writes the table for
// DNServ. The updater creates it when DNServ is told to identify devices
// by hardware address, removes it when that is turned off, and moves it
// to DNServ's image after every update. A helper added by hand (in
// docker-compose.yml) is kept up to date the same way but never removed.

// labelNeighbors marks a helper the updater created.
const labelNeighbors = "dev.dnserv.neighbors"

// isNeighbors reports whether c runs the helper.
func isNeighbors(c *Container) bool {
	return slices.Contains(c.Config.Cmd, "-neighbors")
}

// isSidecar reports whether c is one of DNServ's helper containers
// rather than DNServ itself.
func isSidecar(c *Container) bool { return isUpdater(c) || isNeighbors(c) }

// NeighborsRequest turns the helper on or off.
type NeighborsRequest struct {
	On bool `json:"on"`
}

// NeighborsState says whether the helper runs next to the container.
type NeighborsState struct {
	// Container is the helper's name ("" when there is none).
	Container string `json:"container,omitempty"`
	Running   bool   `json:"running,omitempty"`
	// Managed is true when the updater created it (and removes it when
	// turned off); false for one added by hand.
	Managed bool `json:"managed,omitempty"`
}

// socketVolume is the named volume the updater shares with DNServ.
func (s *Sidecar) socketVolume(ctx context.Context) (string, error) {
	me, err := s.Docker.Inspect(ctx, s.selfID())
	if err != nil {
		return "", fmt.Errorf("can't find the updater's own container: %w", err)
	}
	for _, m := range me.Mounts {
		if m.Destination == SocketDir && m.Type == "volume" {
			return m.Name, nil
		}
	}
	return "", fmt.Errorf("the updater needs a named volume at %s, shared with DNServ", SocketDir)
}

// helpers lists the neighbor helpers on the shared volume.
func (s *Sidecar) helpers(ctx context.Context) ([]*Container, string, error) {
	vol, err := s.socketVolume(ctx)
	if err != nil {
		return nil, "", err
	}
	ids, err := s.Docker.ContainersWithVolume(ctx, vol)
	if err != nil {
		return nil, "", err
	}
	var out []*Container
	for _, id := range ids {
		c, err := s.Docker.Inspect(ctx, id)
		if err != nil {
			return nil, "", err
		}
		if isNeighbors(c) {
			out = append(out, c)
		}
	}
	return out, vol, nil
}

// NeighborsStatus describes the helper.
func (s *Sidecar) NeighborsStatus(ctx context.Context) (NeighborsState, error) {
	hs, _, err := s.helpers(ctx)
	if err != nil || len(hs) == 0 {
		return NeighborsState{}, err
	}
	h := hs[0]
	return NeighborsState{Container: h.Name, Running: h.State.Running, Managed: h.Config.Labels[labelNeighbors] == "managed"}, nil
}

// SetNeighbors starts or removes the helper.
func (s *Sidecar) SetNeighbors(ctx context.Context, on bool) (NeighborsState, error) {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	hs, vol, err := s.helpers(ctx)
	if err != nil {
		return NeighborsState{}, err
	}
	if !on {
		for _, h := range hs {
			if h.Config.Labels[labelNeighbors] != "managed" {
				continue // added by hand: the owner removes it
			}
			if err := s.Docker.ForceRemove(ctx, h.ID); err != nil {
				return NeighborsState{}, err
			}
			s.Log.Info("removed the hardware address helper", "container", h.Name)
		}
		return s.NeighborsStatus(ctx)
	}
	if len(hs) > 0 {
		if h := hs[0]; !h.State.Running {
			if err := s.Docker.Start(ctx, h.ID); err != nil {
				return NeighborsState{}, err
			}
		}
		return s.NeighborsStatus(ctx)
	}
	target, err := s.findTarget(ctx)
	if err != nil {
		return NeighborsState{}, err
	}
	if _, err := s.createNeighbors(ctx, target, vol); err != nil {
		return NeighborsState{}, err
	}
	return s.NeighborsStatus(ctx)
}

// neighborsBody is the create request for a helper running image.
func neighborsBody(image, vol string, labels map[string]string) map[string]any {
	l := map[string]any{labelNeighbors: "managed"}
	for k, v := range labels {
		l[k] = v
	}
	return map[string]any{
		"Image":       image,
		"Cmd":         []string{"-neighbors"},
		"User":        "0:0", // owner of the shared volume; no capabilities at all
		"Labels":      l,
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"HostConfig": map[string]any{
			"NetworkMode":    "host", // to see the host's neighbor table
			"RestartPolicy":  map[string]any{"Name": "unless-stopped"},
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges:true"},
			"ReadonlyRootfs": true,
			"Mounts":         []map[string]any{{"Type": "volume", "Source": vol, "Target": SocketDir}},
			"LogConfig":      map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "1m", "max-file": "2"}},
		},
	}
}

// createNeighbors starts a helper on target's image.
func (s *Sidecar) createNeighbors(ctx context.Context, target *Container, vol string) (string, error) {
	name := target.Name + "-neighbors"
	id, err := s.Docker.Create(ctx, name, neighborsBody(target.Image, vol, nil))
	if err != nil {
		return "", fmt.Errorf("couldn't create the hardware address helper: %w", err)
	}
	if err := s.Docker.Start(ctx, id); err != nil {
		_ = s.Docker.ForceRemove(ctx, id)
		return "", fmt.Errorf("couldn't start the hardware address helper: %w", err)
	}
	s.Log.Info("started the hardware address helper", "container", name)
	return id, nil
}

// refreshNeighbors moves the helper to the image DNServ now runs, after
// an update or a rollback. It never fails the update: DNServ works
// without it (devices are told apart by IP address until it is back).
func (s *Sidecar) refreshNeighbors(ctx context.Context) {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	hs, vol, err := s.helpers(ctx)
	if err != nil || len(hs) == 0 {
		return
	}
	target, err := s.findTarget(ctx)
	if err != nil {
		return
	}
	for _, h := range hs {
		if h.Image == target.Image {
			continue
		}
		if err := s.replaceNeighbors(ctx, h, target, vol); err != nil {
			s.Log.Warn("couldn't update the hardware address helper; devices are told apart by IP address until it runs again", "container", h.Name, "err", err)
		}
	}
}

func (s *Sidecar) replaceNeighbors(ctx context.Context, h, target *Container, vol string) error {
	var body map[string]any
	if h.Config.Labels[labelNeighbors] == "managed" {
		body = neighborsBody(target.Image, vol, nil)
	} else {
		// Added by hand: keep what its owner set (compose labels and
		// all), on the new image.
		oldImg, err := s.Docker.InspectImage(ctx, h.Image)
		if err != nil {
			return err
		}
		ref := h.Config.Image
		if ref == "" || ref == h.Image {
			ref = target.Image
		}
		if body, err = recreateBody(h, oldImg, ref, target.Image, "", ""); err != nil {
			return err
		}
		body["Image"] = target.Image
	}
	name := h.Name
	parked := fmt.Sprintf("%s-old-%d", name, time.Now().Unix())
	if err := s.Docker.Rename(ctx, h.ID, parked); err != nil {
		return err
	}
	_ = s.Docker.Stop(ctx, h.ID, 5*time.Second)
	id, err := s.Docker.Create(ctx, name, body)
	if err == nil {
		if err = s.Docker.Start(ctx, id); err != nil {
			_ = s.Docker.ForceRemove(ctx, id)
		}
	}
	if err != nil {
		// Put the old one back.
		_ = s.Docker.Rename(ctx, h.ID, name)
		_ = s.Docker.Start(ctx, h.ID)
		return err
	}
	s.Log.Info("updated the hardware address helper", "container", name)
	return s.Docker.ForceRemove(ctx, h.ID)
}

// ErrNoNeighbors means the updater is too old to run the helper.
var ErrNoNeighbors = errors.New("this server's updater is too old to start the hardware address helper; update it first (Updates page)")
