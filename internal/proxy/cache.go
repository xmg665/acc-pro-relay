package proxy

import (
	"container/list"
	"net/http"
	"sync"
	"time"
)

type CachedResponse struct {
	RouteID    int64
	StatusCode int
	Headers    http.Header
	Body       []byte
	GzBody     []byte // pre-compressed gzip body (client API gzip), nil when not eligible
	ExpiresAt  time.Time
	StoredAt   time.Time
}

type cacheEntry struct {
	key  string
	resp *CachedResponse
	size int64
}

type MemoryCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int64
	curBytes   int64
	items      map[string]*list.Element
	lru        *list.List
}

func NewMemoryCache(maxEntries int, maxMemoryMB int) *MemoryCache {
	if maxEntries < 100 {
		maxEntries = 2000
	}
	if maxMemoryMB < 4 {
		maxMemoryMB = 64
	}
	return &MemoryCache{
		maxEntries: maxEntries,
		maxBytes:   int64(maxMemoryMB) << 20,
		items:      make(map[string]*list.Element),
		lru:        list.New(),
	}
}

func (c *MemoryCache) UpdateLimits(maxEntries int, maxMemoryMB int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if maxEntries >= 100 {
		c.maxEntries = maxEntries
	}
	if maxMemoryMB >= 4 {
		c.maxBytes = int64(maxMemoryMB) << 20
	}
	c.evictLocked()
}

func (c *MemoryCache) Get(key string) (*CachedResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*cacheEntry)
	if time.Now().After(ent.resp.ExpiresAt) {
		c.removeElementLocked(el)
		return nil, false
	}
	c.lru.MoveToFront(el)
	return ent.resp, true
}

func (c *MemoryCache) Set(key string, resp *CachedResponse) {
	if resp == nil {
		return
	}
	size := int64(len(resp.Body)+len(resp.GzBody)) + 256
	c.mu.Lock()
	defer c.mu.Unlock()
	if size > c.maxBytes/4 {
		return
	}
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*cacheEntry)
		c.curBytes -= ent.size
		ent.resp = resp
		ent.size = size
		c.curBytes += size
		c.lru.MoveToFront(el)
		c.evictLocked()
		return
	}
	ent := &cacheEntry{key: key, resp: resp, size: size}
	el := c.lru.PushFront(ent)
	c.items[key] = el
	c.curBytes += size
	c.evictLocked()
}

func (c *MemoryCache) PurgeAll() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.items)
	c.items = make(map[string]*list.Element)
	c.lru.Init()
	c.curBytes = 0
	return n
}

func (c *MemoryCache) PurgeRoute(routeID int64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for el := c.lru.Front(); el != nil; {
		next := el.Next()
		ent := el.Value.(*cacheEntry)
		if ent.resp.RouteID == routeID {
			c.removeElementLocked(el)
			removed++
		}
		el = next
	}
	return removed
}

func (c *MemoryCache) Stats() (entries int, bytes int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items), c.curBytes
}

func (c *MemoryCache) removeElementLocked(el *list.Element) {
	ent := el.Value.(*cacheEntry)
	delete(c.items, ent.key)
	c.curBytes -= ent.size
	if c.curBytes < 0 {
		c.curBytes = 0
	}
	c.lru.Remove(el)
}

func (c *MemoryCache) evictLocked() {
	now := time.Now()
	for len(c.items) > c.maxEntries || c.curBytes > c.maxBytes {
		back := c.lru.Back()
		if back == nil {
			break
		}
		c.removeElementLocked(back)
	}
	// Opportunistically expire tail if stale
	for i := 0; i < 4; i++ {
		back := c.lru.Back()
		if back == nil {
			break
		}
		if now.After(back.Value.(*cacheEntry).resp.ExpiresAt) {
			c.removeElementLocked(back)
		} else {
			break
		}
	}
}
