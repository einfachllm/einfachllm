
local now = tonumber(ARGV[1])
for i = 1, #KEYS do
  local limit = tonumber(ARGV[2 * i])
  local amount = tonumber(ARGV[2 * i + 1])
  local b = redis.call('HMGET', KEYS[i], 'c', 'l', 'u')
  local level
  if not b[1] or tonumber(b[1]) ~= limit then
    level = limit
  else
    local elapsed = now - tonumber(b[3])
    if elapsed < 0 then elapsed = 0 end
    level = tonumber(b[2]) + elapsed * limit / 60.0
    if level > limit then level = limit end
  end
  level = level - amount
  if level < -limit then level = -limit end
  redis.call('HSET', KEYS[i], 'c', limit, 'l', tostring(level), 'u', tostring(now))
  local ttl = 61
  if limit > 0 then ttl = math.ceil((limit - level) * 60.0 / limit) + 1 end
  redis.call('EXPIRE', KEYS[i], ttl)
end
return nil
