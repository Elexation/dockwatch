package inventory

import (
	"context"
	"strings"
	"sync"

	"github.com/moby/moby/client"
)

// dockerClient is the subset of the Docker API the reader needs. The real
// *client.Client satisfies it; tests supply a fake.
type dockerClient interface {
	ContainerList(ctx context.Context, options client.ContainerListOptions) (client.ContainerListResult, error)
	ContainerInspect(ctx context.Context, containerID string, options client.ContainerInspectOptions) (client.ContainerInspectResult, error)
	ImageInspect(ctx context.Context, imageID string, opts ...client.ImageInspectOption) (client.ImageInspectResult, error)
}

// Compile-time guarantee that the real client matches the interface above, so
// a signature drift in a future SDK bump fails the build here, not at the call.
var _ dockerClient = (*client.Client)(nil)

// DialDocker returns a Docker client for the unix socket at sock. It connects
// lazily on first use, so a down daemon surfaces as docker: unavailable on Read
// rather than failing startup.
func DialDocker(sock string) (*client.Client, error) {
	return client.New(client.WithHost("unix://" + sock))
}

// Reader reads running containers from a Docker daemon and renders them as an
// Inventory. The agent uses it for its own host; the hub uses it for its local
// host. host is the display name stamped on the result.
type Reader struct {
	cli  dockerClient
	host string

	mu   sync.Mutex
	refs map[string]string // container ID to image name, from the last full read
}

// NewReader returns a Reader over cli, labeling results with host.
func NewReader(cli dockerClient, host string) *Reader {
	return &Reader{cli: cli, host: host}
}

// Read returns the current inventory. It always yields a usable Inventory: when
// the Docker daemon is unreachable the result has Docker == DockerUnavailable
// and no containers, and the underlying error is returned for logging only
// (callers should still use the Inventory). A failure to inspect a single
// image degrades that container's registry fields but never aborts the read.
// If ctx ends partway through, the result is reported as unavailable instead:
// the remaining containers would carry no repo digests, which downstream reads
// as local builds.
func (r *Reader) Read(ctx context.Context) (Inventory, error) {
	inv := Inventory{
		V:          WireVersion,
		Host:       r.host,
		Docker:     DockerOK,
		Containers: []Container{},
	}

	list, err := r.cli.ContainerList(ctx, client.ContainerListOptions{})
	if err != nil {
		inv.Docker = DockerUnavailable
		return inv, err
	}

	refs := make(map[string]string, len(list.Items))
	cache := make(map[string]client.ImageInspectResult)
	for _, s := range list.Items {
		c := Container{
			Name:        containerName(s.Names),
			Image:       r.imageRef(ctx, s.ID, s.Image),
			ImageID:     s.ImageID,
			State:       string(s.State),
			Labels:      dwLabels(s.Labels),
			RepoDigests: []string{},
		}
		if !isImageID(c.Image) {
			refs[s.ID] = c.Image
		}
		if s.Health != nil {
			c.Health = string(s.Health.Status)
		}

		insp, ok := cache[s.ImageID]
		if !ok {
			if got, ierr := r.cli.ImageInspect(ctx, s.ImageID); ierr == nil {
				cache[s.ImageID] = got
				insp, ok = got, true
			}
		}
		if ok {
			if len(insp.RepoDigests) > 0 {
				c.RepoDigests = insp.RepoDigests
			}
			c.Arch = insp.Architecture
			c.OS = insp.Os
		}

		inv.Containers = append(inv.Containers, c)
	}
	if err := ctx.Err(); err != nil {
		inv.Docker, inv.Containers = DockerUnavailable, []Container{}
		return inv, err
	}
	r.mu.Lock()
	r.refs = refs
	r.mu.Unlock()
	return inv, nil
}

// imageRef returns the image reference the container was started from. Once its
// tag moves to a newer image (a pull without recreating the container), the
// container list reports the bare image ID instead, which no registry knows.
// The name from an earlier read is used first. Inspecting is the fallback, and a
// socket filter should refuse it, since it returns the container's environment.
func (r *Reader) imageRef(ctx context.Context, containerID, listed string) string {
	if !isImageID(listed) {
		return listed
	}
	r.mu.Lock()
	known, ok := r.refs[containerID]
	r.mu.Unlock()
	if ok {
		return known
	}
	insp, err := r.cli.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
	if err != nil || insp.Container.Config == nil || insp.Container.Config.Image == "" {
		return listed
	}
	return insp.Container.Config.Image
}

func isImageID(image string) bool { return strings.HasPrefix(image, "sha256:") }

func containerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}

// dwLabels keeps only dw.* labels; everything else is stripped at the source.
func dwLabels(in map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range in {
		if strings.HasPrefix(k, "dw.") {
			out[k] = v
		}
	}
	return out
}
