package authority

import (
	"sync"

	"webtyp.com/auth"
	"webtyp.com/time"
)

const maxCacheUsers = 1000

type userCacheItem struct {
	key string
	val *auth.User
	at  time.Unix // older than cacheTTL → read the table again (a user suspended in another instance)
}

type userCache struct {
	mu    sync.RWMutex
	items []userCacheItem
}

func newUserCache() *userCache {
	return &userCache{
		items: make([]userCacheItem, 0, maxCacheUsers),
	}
}

func (c *userCache) Get(id string) (*auth.User, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.NowUnix()
	for _, item := range c.items {
		if item.key == id {
			if now-item.at >= cacheTTL {
				return nil, false
			}
			return item.val, true
		}
	}
	return nil, false
}

func (c *userCache) Set(id string, u *auth.User) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.NowUnix()
	for i, item := range c.items {
		if item.key == id {
			c.items[i].val = u
			c.items[i].at = now
			return
		}
	}

	if len(c.items) >= maxCacheUsers {
		// Evict oldest (FIFO)
		c.items = c.items[1:]
	}
	c.items = append(c.items, userCacheItem{key: id, val: u, at: now})
}

func (c *userCache) Delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, item := range c.items {
		if item.key == id {
			c.items = append(c.items[:i], c.items[i+1:]...)
			return
		}
	}
}

func (c *userCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make([]userCacheItem, 0, maxCacheUsers)
}
