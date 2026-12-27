package token

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RedisEvalFunc adapts a Redis client's Eval call without adding a dependency.
type RedisEvalFunc func(context.Context, string, []string, ...any) (any, error)
type RedisStore struct {
	eval RedisEvalFunc
	keys []string
}

func NewRedisStore(eval RedisEvalFunc, prefix string) (*RedisStore, error) {
	if eval == nil {
		return nil, errors.New("token: Redis Eval function is required")
	}
	if prefix == "" {
		prefix = "goxis:security:refresh"
	}
	records := prefix + ":records"
	base := redisSlot(records)
	return &RedisStore{eval: eval, keys: []string{records, base + ":expiry", base + ":index"}}, nil
}

// redisSlot returns a base for keys that share the slot of name, as Redis
// Cluster requires for the keys of a script. A key without a hash tag shares
// its slot with keys that use its whole name as the tag.
func redisSlot(name string) string {
	if _, rest, ok := strings.Cut(name, "{"); ok && strings.Index(rest, "}") > 0 {
		return name
	}
	return "{" + name + "}"
}

// redisPrelude maintains three keys: a hash with every record, a sorted set
// ordered by expiration and a sorted set that indexes family, user and session.
// Index members carry the value length, so no identifier can match another.
// Records written before the indexes existed are indexed on first use, which
// also covers rolling upgrades where both versions write.
const redisPrelude = `local rec,exp,idx=KEYS[1],KEYS[2],KEYS[3]
local fields={'family_id','user_id','session_id'}
local function prefix(f,v) return f..':'..#v..':'..v..':' end
local function put(e) redis.call('HSET',rec,e.token_id,cjson.encode(e)) end
local function index(e)
  redis.call('ZADD',exp,string.format('%.0f',e.expires_at),e.token_id)
  for _,f in ipairs(fields) do redis.call('ZADD',idx,'0',prefix(f,e[f])..e.token_id) end
end
if redis.call('HLEN',rec)~=redis.call('ZCARD',exp) then
  redis.call('DEL',exp,idx)
  local all=redis.call('HGETALL',rec)
  for i=2,#all,2 do index(cjson.decode(all[i])) end
end
local function revoke(f,v)
  local p=prefix(f,v)
  for _,m in ipairs(redis.call('ZRANGEBYLEX',idx,'['..p,'('..p..'\255')) do
    local raw=redis.call('HGET',rec,string.sub(m,#p+1))
    if raw then local e=cjson.decode(raw); if e.active then e.active=false; put(e) end end
  end
end
local function clean(now)
  for _,id in ipairs(redis.call('ZRANGEBYSCORE',exp,'-inf',now,'LIMIT','0','100')) do
    local raw=redis.call('HGET',rec,id)
    if raw then
      local e=cjson.decode(raw)
      for _,f in ipairs(fields) do redis.call('ZREM',idx,prefix(f,e[f])..id) end
      redis.call('HDEL',rec,id)
    end
    redis.call('ZREM',exp,id)
  end
end
`

const redisStoreScript = redisPrelude + `local n=cjson.decode(ARGV[1])
if redis.call('HEXISTS',rec,n.token_id)==1 then return 0 end
clean(ARGV[2]); put(n); index(n)
return 1`

const redisRotateScript = redisPrelude + `local current=redis.call('HGET',rec,ARGV[1])
if not current then return 0 end
local e,n=cjson.decode(current),cjson.decode(ARGV[2])
if e.consumed then revoke('family_id',e.family_id); return 2 end
if not e.active or e.expires_at<=tonumber(ARGV[3]) then return 0 end
for _,f in ipairs(fields) do if n[f]~=e[f] then return 0 end end
if redis.call('HEXISTS',rec,n.token_id)==1 then return 0 end
e.active=false; e.consumed=true; put(e)
clean(ARGV[3]); put(n); index(n)
return 1`

const redisRevokeScript = redisPrelude + `revoke(ARGV[1],ARGV[2])
return 1`

func (s *RedisStore) Store(r RefreshRecord) error {
	if err := validRecord(r); err != nil {
		return err
	}
	b, _ := json.Marshal(redisRecord(r, true, false))
	v, err := s.eval(context.Background(), redisStoreScript, s.keys, string(b), time.Now().Unix())
	if err != nil {
		return err
	}
	if num(v) != 1 {
		return errors.New("token: duplicate refresh identifier")
	}
	return nil
}
func (s *RedisStore) Rotate(old string, n RefreshRecord) (RotationStatus, error) {
	if err := validRecord(n); err != nil {
		return RotationRejected, err
	}
	b, _ := json.Marshal(redisRecord(n, true, false))
	v, err := s.eval(context.Background(), redisRotateScript, s.keys, old, string(b), time.Now().Unix())
	if err != nil {
		return RotationRejected, err
	}
	if num(v) == 1 {
		return RotationSucceeded, nil
	}
	if num(v) == 2 {
		return RotationReuseDetected, nil
	}
	return RotationRejected, nil
}
func (s *RedisStore) RevokeUser(id string) error {
	_, err := s.eval(context.Background(), redisRevokeScript, s.keys, "user_id", id)
	return err
}
func (s *RedisStore) RevokeSession(id string) error {
	_, err := s.eval(context.Background(), redisRevokeScript, s.keys, "session_id", id)
	return err
}
func redisRecord(r RefreshRecord, active, consumed bool) map[string]any {
	return map[string]any{"token_id": r.TokenID, "family_id": r.FamilyID, "user_id": r.UserID, "session_id": r.SessionID, "expires_at": r.ExpiresAt.Unix(), "active": active, "consumed": consumed}
}
func num(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case string:
		var i int64
		_, _ = fmt.Sscan(n, &i)
		return i
	case []byte:
		var i int64
		_, _ = fmt.Sscan(string(n), &i)
		return i
	}
	return 0
}
