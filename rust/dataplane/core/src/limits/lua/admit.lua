
local now = tonumber(ARGV[1])
local levels = {}
for i = 1, #KEYS do
  local limit = tonumber(ARGV[2 * i])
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
  levels[i] = level
  if level < 1.0 then
    local retry = 60.0
    if limit > 0 then
      retry = (1.0 - level) * 60.0 / limit
      if retry < 0 then retry = 0 end
    end
    return {i, tostring(retry)}
  end
end
for i = 1, #KEYS do
  local consume = tonumber(ARGV[2 * i + 1])
  if consume > 0 then
    local limit = tonumber(ARGV[2 * i])
    local level = levels[i] - consume
    if level < -limit then level = -limit end
    redis.call('HSET', KEYS[i], 'c', limit, 'l', tostring(level), 'u', tostring(now))
    local ttl = 61
    if limit > 0 then ttl = math.ceil((limit - level) * 60.0 / limit) + 1 end
    redis.call('EXPIRE', KEYS[i], ttl)
  end
end
return nil
