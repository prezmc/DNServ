//go:build docker

package update

// Runs the updater against a real Docker engine and a local registry:
//
//	go test -tags docker -run TestDockerReplace ./internal/update/
//
// It needs /var/run/docker.sock and pulls alpine and registry:2.

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func sh(t *testing.T, args ...string) string {
	t.Helper()
	var stderr strings.Builder
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = &stderr // pull progress goes here, not into the answer
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v\n%s%s", args, err, out, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// pushVersion builds a tiny image that behaves as told and pushes it to
// the registry as updtest:latest. It is tagged under 127.0.0.1:5000, so
// the localhost:5000 name the container runs from only moves when the
// updater pulls, as on a real server.
func pushVersion(t *testing.T, rev, cmd string) {
	dir := t.TempDir()
	df := "FROM alpine:3.22\nLABEL org.opencontainers.image.revision=" + rev + "\nENV FROM_IMAGE=" + rev + "\nHEALTHCHECK --interval=1s --start-period=1s CMD test -f /tmp/up\nCMD [\"sh\",\"-c\",\"" + cmd + "\"]\n"
	if err := os.WriteFile(dir+"/Dockerfile", []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "docker", "build", "-q", "-t", "127.0.0.1:5000/updtest:latest", dir)
	sh(t, "docker", "push", "-q", "127.0.0.1:5000/updtest:latest")
	// Every published image also gets a sha-<7> tag, which rollbacks use.
	sh(t, "docker", "tag", "127.0.0.1:5000/updtest:latest", "127.0.0.1:5000/updtest:sha-"+rev[:7])
	sh(t, "docker", "push", "-q", "127.0.0.1:5000/updtest:sha-"+rev[:7])
}

// The test images' revisions.
var r1, r2, r3, r4 = strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)

func TestDockerReplace(t *testing.T) {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		t.Skip("no Docker")
	}
	cleanup := func() {
		for _, c := range []string{"updtest", "updtest-self", "updtest-registry"} {
			exec.Command("docker", "rm", "-f", c).Run()
		}
		exec.Command("docker", "network", "rm", "updtest-net").Run()
		exec.Command("docker", "volume", "rm", "updtest-sock", "updtest-data").Run()
	}
	cleanup()
	t.Cleanup(cleanup)
	sh(t, "docker", "run", "-d", "--name", "updtest-registry", "-p", "5000:5000", "registry:2")
	time.Sleep(2 * time.Second)

	good := "trap 'exit 0' TERM; touch /tmp/up; sleep 3600 & wait"
	pushVersion(t, r1, good)
	sh(t, "docker", "pull", "-q", "localhost:5000/updtest:latest")
	sh(t, "docker", "network", "create", "updtest-net")
	sh(t, "docker", "run", "-d", "--name", "updtest", "--restart", "unless-stopped", "--network", "updtest-net", "--network-alias", "dns",
		"-p", "127.0.0.1:18053:53/udp", "-e", "TZ=Europe/Dublin", "-l", "com.example.mine=yes",
		"-v", "updtest-data:/data", "-v", "updtest-sock:"+SocketDir, "localhost:5000/updtest:latest")
	// Stand-in for the updater's own container, so the target is found
	// the way the real one finds it: the other user of the socket volume.
	self := sh(t, "docker", "run", "-d", "--name", "updtest-self", "-v", "updtest-sock:"+SocketDir, "alpine:3.22", "sleep", "3600")

	d := NewDocker("/var/run/docker.sock")
	s := &Sidecar{Docker: d, Self: self, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)), HealthWait: 40 * time.Second, Poll: 500 * time.Millisecond}
	ctx := context.Background()
	// Pull of the same image: nothing to do.
	sh(t, "docker", "pull", "-q", "localhost:5000/updtest:latest")
	if st, msg := s.Replace(ctx, Request{}); st != JobUpToDate {
		t.Fatalf("same image: %s %s", st, msg)
	}
	if st := s.Status(ctx); st.Target != "updtest" || st.Revision != r1 || st.Image != "localhost:5000/updtest:latest" {
		t.Fatalf("status %+v", st)
	}

	// A good new version replaces the container, keeping its settings.
	pushVersion(t, r2, good)
	if st, msg := s.Replace(ctx, Request{}); st != JobDone {
		t.Fatalf("v2: %s %s", st, msg)
	}
	f := `{{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "com.example.mine"}} {{.HostConfig.RestartPolicy.Name}} {{(index (index .HostConfig.PortBindings "53/udp") 0).HostPort}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}} {{range .Mounts}}{{.Name}},{{end}} {{.State.Health.Status}}`
	got := sh(t, "docker", "inspect", "-f", f, "updtest")
	if want := r2 + " yes unless-stopped 18053 updtest-net "; !strings.HasPrefix(got, want) || !strings.HasSuffix(got, " healthy") || !strings.Contains(got, "updtest-data,") || !strings.Contains(got, "updtest-sock,") {
		t.Fatalf("after update: %q", got)
	}
	env := sh(t, "docker", "inspect", "-f", "{{range .Config.Env}}{{.}} {{end}}", "updtest")
	if !strings.Contains(env, "TZ=Europe/Dublin") || !strings.Contains(env, "FROM_IMAGE="+r2) || strings.Contains(env, "FROM_IMAGE="+r1) {
		t.Fatalf("env %q", env)
	}
	if aliases := sh(t, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "updtest-net").Aliases}}`, "updtest"); !strings.Contains(aliases, "dns") {
		t.Fatalf("aliases %q", aliases)
	}
	if n := sh(t, "docker", "ps", "-a", "-q", "--filter", "name=updtest-old"); n != "" {
		t.Fatal("old container left behind")
	}

	// Rolling back goes to the earlier version's sha- tag, and remembers
	// that the container follows :latest, so the next update returns.
	if st, msg := s.Replace(ctx, Request{Revision: r1}); st != JobDone {
		t.Fatalf("rollback to r1: %s %s", st, msg)
	}
	lf := `{{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "` + labelTrack + `"}}`
	if got := sh(t, "docker", "inspect", "-f", lf, "updtest"); got != r1+" localhost:5000/updtest:latest" {
		t.Fatalf("after rollback: %q", got)
	}
	if st := s.Status(ctx); st.Image != "localhost:5000/updtest:latest" || st.Revision != r1 {
		t.Fatalf("status after rollback %+v", st)
	}
	if st, msg := s.Replace(ctx, Request{}); st != JobDone {
		t.Fatalf("update after rollback: %s %s", st, msg)
	}
	if got := sh(t, "docker", "inspect", "-f", lf, "updtest"); got != r2 {
		t.Fatalf("after re-update: %q", got)
	}

	// A version that won't start is undone.
	pushVersion(t, r3, "exit 3")
	if st, msg := s.Replace(ctx, Request{}); st != JobRolledBack {
		t.Fatalf("v3: %s %s", st, msg)
	}
	if got := sh(t, "docker", "inspect", "-f", `{{index .Config.Labels "org.opencontainers.image.revision"}} {{.State.Running}}`, "updtest"); got != r2+" true" {
		t.Fatalf("after rollback: %q", got)
	}

	// One that starts but never becomes healthy is undone too.
	pushVersion(t, r4, "trap 'exit 0' TERM; sleep 3600 & wait")
	s.HealthWait = 8 * time.Second
	if st, msg := s.Replace(ctx, Request{}); st != JobRolledBack {
		t.Fatalf("v4: %s %s", st, msg)
	}
	if got := sh(t, "docker", "inspect", "-f", `{{index .Config.Labels "org.opencontainers.image.revision"}} {{.State.Running}}`, "updtest"); got != r2+" true" {
		t.Fatalf("after rollback: %q", got)
	}
}

// pushAs builds a tiny DNServ-named image that behaves as told and
// pushes it to the local registry under each of tags.
func pushAs(t *testing.T, rev, cmd string, tags ...string) {
	dir := t.TempDir()
	df := "FROM alpine:3.22\nLABEL org.opencontainers.image.revision=" + rev + "\nHEALTHCHECK --interval=1s --start-period=1s CMD test -f /tmp/up\nCMD [\"sh\",\"-c\",\"" + cmd + "\"]\n"
	if err := os.WriteFile(dir+"/Dockerfile", []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "docker", "build", "-q", "-t", "127.0.0.1:5000/dnserv:build-"+rev[:7], dir)
	for _, tag := range tags {
		sh(t, "docker", "tag", "127.0.0.1:5000/dnserv:build-"+rev[:7], "127.0.0.1:5000/dnserv:"+tag)
		sh(t, "docker", "push", "-q", "127.0.0.1:5000/dnserv:"+tag)
	}
}

// The updater moves itself to the image and channel its DNServ follows,
// keeping its own settings, and a new updater removes the one it
// replaced.
func TestDockerSelfUpdate(t *testing.T) {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		t.Skip("no Docker")
	}
	const name = "updself-updater"
	cleanup := func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "name=updself").Output()
		for _, id := range strings.Fields(string(out)) {
			exec.Command("docker", "rm", "-f", id).Run()
		}
		exec.Command("docker", "rm", "-f", "updtest-registry").Run()
		exec.Command("docker", "volume", "rm", "updself-sock").Run()
	}
	cleanup()
	t.Cleanup(cleanup)
	sh(t, "docker", "run", "-d", "--name", "updtest-registry", "-p", "5000:5000", "registry:2")
	time.Sleep(2 * time.Second)

	good := "trap 'exit 0' TERM; touch /tmp/up; sleep 3600 & wait"
	// Releases (:stable) are at r1; every change (:latest) at r2.
	pushAs(t, r1, good, "stable", "latest")
	pushAs(t, r2, good, "latest")
	sh(t, "docker", "pull", "-q", "localhost:5000/dnserv:stable")
	sh(t, "docker", "pull", "-q", "localhost:5000/dnserv:latest")
	sh(t, "docker", "run", "-d", "--name", "updself", "-v", "updself-sock:"+SocketDir, "localhost:5000/dnserv:stable")
	// The updater, as older setups made it: on :latest while DNServ
	// follows :stable. "sh -c ... -updater" makes it look like one.
	run := func(cname, ref string) string {
		return sh(t, "docker", "run", "-d", "--name", cname, "--restart", "unless-stopped", "--no-healthcheck",
			"-l", "com.example.mine=yes", "-e", "KEEP=1", "-v", "updself-sock:"+SocketDir,
			ref, "sh", "-c", good, "-updater")
	}
	old := run(name, "localhost:5000/dnserv:latest")

	d := NewDocker("/var/run/docker.sock")
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx := context.Background()
	s := &Sidecar{Docker: d, Self: old, Log: log, HealthWait: 40 * time.Second, Poll: 500 * time.Millisecond, LeaveDelay: time.Second}
	if err := s.updateSelf(ctx); err != nil {
		t.Fatal(err)
	}
	f := `{{.Config.Image}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "com.example.mine"}} {{.HostConfig.RestartPolicy.Name}} {{.State.Running}} {{.Config.Cmd}} {{range .Config.Env}}{{.}},{{end}} {{range .Mounts}}{{.Name}},{{end}}`
	got := sh(t, "docker", "inspect", "-f", f, name)
	if !strings.HasPrefix(got, "localhost:5000/dnserv:stable "+r1+" yes unless-stopped true [sh -c ") || !strings.Contains(got, "-updater]") || !strings.Contains(got, "KEEP=1,") || !strings.Contains(got, "updself-sock,") {
		t.Fatalf("after self-update: %q", got)
	}
	if n := sh(t, "docker", "ps", "-aq", "--filter", "id="+old); n != "" {
		t.Fatal("the replaced updater is still there")
	}
	// Again: nothing to do.
	cur := sh(t, "docker", "inspect", "-f", "{{.Id}}", name)
	s2 := &Sidecar{Docker: d, Self: cur, Log: log, TidyDelay: time.Millisecond, LeaveDelay: time.Second}
	if err := s2.updateSelf(ctx); err != nil {
		t.Fatal(err)
	}
	if now := sh(t, "docker", "inspect", "-f", "{{.Id}}", name); now != cur {
		t.Fatal("replaced although current")
	}

	// A replaced updater still around (it removes itself only after a
	// while): the new one still finds its DNServ, then removes it.
	parked := run(name+"-old-1", "localhost:5000/dnserv:latest")
	if st := s2.Status(ctx); st.Target != "updself" || st.Error != "" || !st.SelfUpdate {
		t.Fatalf("status with the old updater still there: %+v", st)
	}
	s2.Tidy(ctx)
	if n := sh(t, "docker", "ps", "-aq", "--filter", "id="+parked); n != "" {
		t.Fatal("Tidy left the replaced updater")
	}
	if now := sh(t, "docker", "inspect", "-f", "{{.State.Running}}", name); now != "true" {
		t.Fatal("Tidy touched the running updater")
	}

	// The one-line setup, run again, brings an older updater (one that
	// can't update itself) onto DNServ's image.
	sh(t, "docker", "rm", "-f", name)
	run(name, "localhost:5000/dnserv:latest")
	u, err := d.Inspect(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := refreshUpdater(ctx, d, u, "localhost:5000/dnserv:stable", os.Stderr); err != nil {
		t.Fatal(err)
	}
	if got := sh(t, "docker", "inspect", "-f", f, name); !strings.HasPrefix(got, "localhost:5000/dnserv:stable "+r1+" yes unless-stopped true [sh -c ") || !strings.Contains(got, "KEEP=1,") {
		t.Fatalf("after setup again: %q", got)
	}
	if n := sh(t, "docker", "ps", "-aq", "--filter", "name="+name+"-old"); n != "" {
		t.Fatal("setup left the old updater")
	}
}

// The updater starts the hardware address helper on DNServ's image, with
// nothing but the host network and the shared volume, still finds DNServ
// with the helper on the volume, moves the helper to DNServ's new image,
// and removes it when told.
func TestDockerNeighbors(t *testing.T) {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		t.Skip("no Docker")
	}
	cleanup := func() {
		for _, c := range []string{"nbtest", "nbtest-self", "nbtest-neighbors"} {
			exec.Command("docker", "rm", "-f", c).Run()
		}
		exec.Command("docker", "volume", "rm", "nbtest-sock").Run()
	}
	cleanup()
	t.Cleanup(cleanup)
	build := func(tag, rev string) {
		dir := t.TempDir()
		// Any arguments (such as -neighbors) are ignored; it just runs.
		df := "FROM alpine:3.22\nLABEL org.opencontainers.image.revision=" + rev + "\nENTRYPOINT [\"sh\",\"-c\",\"trap 'exit 0' TERM; sleep 3600 & wait\",\"x\"]\n"
		if err := os.WriteFile(dir+"/Dockerfile", []byte(df), 0o644); err != nil {
			t.Fatal(err)
		}
		sh(t, "docker", "build", "-q", "-t", tag, dir)
	}
	build("nbtest:v1", r1)
	sh(t, "docker", "run", "-d", "--name", "nbtest", "-v", "nbtest-sock:"+SocketDir, "nbtest:v1")
	self := sh(t, "docker", "run", "-d", "--name", "nbtest-self", "-v", "nbtest-sock:"+SocketDir, "alpine:3.22", "sleep", "3600")
	d := NewDocker("/var/run/docker.sock")
	s := &Sidecar{Docker: d, Self: self, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	ctx := context.Background()

	st, err := s.SetNeighbors(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if st.Container != "nbtest-neighbors" || !st.Managed {
		t.Fatalf("helper = %+v", st)
	}
	f := `{{.HostConfig.NetworkMode}} {{.HostConfig.CapDrop}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.SecurityOpt}} {{.Config.Cmd}} {{.Config.User}} {{range .Mounts}}{{.Name}}:{{.Destination}},{{end}} {{.State.Running}}`
	got := sh(t, "docker", "inspect", "-f", f, "nbtest-neighbors")
	if want := "host [ALL] true [no-new-privileges:true] [-neighbors] 0:0 nbtest-sock:" + SocketDir + ", true"; got != want {
		t.Fatalf("helper settings\n got %q\nwant %q", got, want)
	}
	// Asking again changes nothing.
	if st, err := s.SetNeighbors(ctx, true); err != nil || st.Container != "nbtest-neighbors" {
		t.Fatalf("again: %+v %v", st, err)
	}
	// DNServ is still the one container to update.
	if tg, err := s.findTarget(ctx); err != nil || tg.Name != "nbtest" {
		t.Fatalf("target with the helper on the volume: %v %v", tg, err)
	}
	if ss := s.Status(ctx); !ss.Neighbors || ss.Helper == nil || ss.Helper.Container != "nbtest-neighbors" {
		t.Fatalf("status = %+v", ss)
	}

	// DNServ moves to a new image; the helper follows.
	build("nbtest:v1", r2)
	sh(t, "docker", "rm", "-f", "nbtest")
	sh(t, "docker", "run", "-d", "--name", "nbtest", "-v", "nbtest-sock:"+SocketDir, "nbtest:v1")
	s.refreshNeighbors(ctx)
	lf := `{{index .Config.Labels "org.opencontainers.image.revision"}} {{.HostConfig.NetworkMode}} {{.State.Running}}`
	if got := sh(t, "docker", "inspect", "-f", lf, "nbtest-neighbors"); got != r2+" host true" {
		t.Fatalf("after DNServ's update the helper is %q", got)
	}
	if n := sh(t, "docker", "ps", "-a", "-q", "--filter", "name=nbtest-neighbors-old"); n != "" {
		t.Fatal("old helper left behind")
	}

	if st, err := s.SetNeighbors(ctx, false); err != nil || st.Container != "" {
		t.Fatalf("off: %+v %v", st, err)
	}
	if n := sh(t, "docker", "ps", "-a", "-q", "--filter", "name=nbtest-neighbors"); n != "" {
		t.Fatal("helper not removed")
	}
}
