// Package releases is the CR-observed digest cache: the
// refresh path verifies the requested digest against the LIVE
// AgentRelease before minting (§5.8), and revokes leases the moment a
// release is deleted or observed terminal. It watches the cluster with
// a dynamic informer — no codegen — keyed off the immutable
// spec.artifact.digest pin (status.children may lag a rollout and is
// deliberately not consulted).
package releases

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/cache"
)

// agentReleases is the namespaced CRD the operator owns.
var agentReleases = schema.GroupVersionResource{
	Group: "agents.weftplane.io", Version: "v1alpha1", Resource: "agentreleases",
}

var agentReleaseKind = schema.GroupVersionKind{
	Group: "agents.weftplane.io", Version: "v1alpha1", Kind: "AgentRelease",
}

// forceDeleteAnnotation marks an object being torn down past its
// finalizer; presence is terminal even before the API server confirms.
const forceDeleteAnnotation = "agents.weftplane.io/force-delete"

// RevokeFunc is called on every deletion/terminal observation — the
// lease store's revoke hook (nil is legal: no leases to revoke).
type RevokeFunc func(releaseRef string)

// Source is the live release view the refresh path authenticates
// against.
type Source interface {
	// DigestFor returns the CR-observed digest and whether the release
	// is live (exists, not terminating, informer synced).
	DigestFor(releaseRef string) (digest string, live bool)
}

// Cache is the dynamic-informer-backed Source. Until the initial list
// syncs, every lookup reports not-live — refresh fails closed.
type Cache struct {
	clusterName string
	onRevoke    RevokeFunc

	mu      sync.RWMutex
	digests map[string]string // "ns/name" → spec.artifact.digest
	dead    map[string]bool
	synced  atomic.Bool
}

// New starts the informer (runs until ctx is done) and returns the
// cache immediately; DigestFor denies until the initial list lands, so
// a missing CRD degrades to deny rather than a hung startup. clusterName
// is the ref's first segment — refs naming another cluster never verify
// (the informer observes only this cluster).
func New(ctx context.Context, dyn dynamic.Interface, clusterName string, onRevoke RevokeFunc) *Cache {
	c := &Cache{
		clusterName: clusterName,
		onRevoke:    onRevoke,
		digests:     map[string]string{},
		dead:        map[string]bool{},
	}
	proto := &unstructured.Unstructured{}
	proto.SetGroupVersionKind(agentReleaseKind)
	lw := &cache.ListWatch{
		ListFunc: func(opts metav1.ListOptions) (runtime.Object, error) {
			return dyn.Resource(agentReleases).Namespace(metav1.NamespaceAll).List(ctx, opts)
		},
		WatchFunc: func(opts metav1.ListOptions) (watch.Interface, error) {
			return dyn.Resource(agentReleases).Namespace(metav1.NamespaceAll).Watch(ctx, opts)
		},
	}
	_, informer := cache.NewIndexerInformer(lw, proto, 30*time.Second,
		cache.ResourceEventHandlerFuncs{
			AddFunc:    c.upsert,
			UpdateFunc: func(_, next any) { c.upsert(next) },
			DeleteFunc: c.remove,
		},
		cache.Indexers{},
	)
	go informer.Run(ctx.Done())
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
			return // context cancelled at shutdown; deny until then
		}
		c.synced.Store(true)
	}()
	return c
}

// Synced reports whether the initial list has landed (readyz leg).
func (c *Cache) Synced() bool { return c.synced.Load() }

func (c *Cache) upsert(obj any) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u == nil {
		return
	}
	terminating := u.GetDeletionTimestamp() != nil || u.GetAnnotations()[forceDeleteAnnotation] != ""
	digest, _, _ := unstructured.NestedString(u.Object, "spec", "artifact", "digest")
	key := u.GetNamespace() + "/" + u.GetName()

	c.mu.Lock()
	if terminating || digest == "" {
		c.dead[key] = true
		delete(c.digests, key)
	} else {
		c.dead[key] = false
		c.digests[key] = digest
	}
	c.mu.Unlock()

	if terminating {
		c.revokeRef(u.GetNamespace(), u.GetName())
	}
}

func (c *Cache) remove(obj any) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		// DeletedFinalStateUnknown: the object died with the watch; treat
		// the tombstone's payload as the last truth.
		if fsu, ok2 := obj.(cache.DeletedFinalStateUnknown); ok2 {
			c.remove(fsu.Obj)
		}
		return
	}
	key := u.GetNamespace() + "/" + u.GetName()
	c.mu.Lock()
	c.dead[key] = true
	delete(c.digests, key)
	c.mu.Unlock()
	c.revokeRef(u.GetNamespace(), u.GetName())
}

// DigestFor implements Source.
func (c *Cache) DigestFor(releaseRef string) (string, bool) {
	parts := strings.Split(releaseRef, "/")
	if len(parts) != 3 || parts[0] != c.clusterName {
		return "", false
	}
	if !c.synced.Load() {
		return "", false
	}
	key := parts[1] + "/" + parts[2]
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.dead[key] {
		return "", false
	}
	d, ok := c.digests[key]
	return d, ok
}

func (c *Cache) revokeRef(namespace, name string) {
	if c.onRevoke != nil {
		c.onRevoke(c.clusterName + "/" + namespace + "/" + name)
	}
}
