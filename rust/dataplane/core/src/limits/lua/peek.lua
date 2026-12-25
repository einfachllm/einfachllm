
local now = tonumber(ARGV[1])
local out = {}
for i = 1, #KEYS do
  local limit = tonumber(ARGV[i + 1])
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
  out[i] = tostring(level)
end
return out
