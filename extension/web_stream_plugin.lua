-- Wireshark Live Stream Lua Extension
-- Save this file to: %APPDATA%\Wireshark\plugins\web_stream_plugin.lua
-- Or place it in the Wireshark Extension/extension/ folder and link it.

local tap = Listener.new(nil, nil)
local log_path = "C:\\Users\\plit04\\Downloads\\Wireshark Extension\\backend\\stream_log.json"

-- Helper to escape string values for valid JSON output
local function escape_json(str)
    if not str then return "" end
    -- Escape backslashes, double quotes, and control/newline characters
    str = tostring(str):gsub('\\', '\\\\')
    str = str:gsub('"', '\\"')
    str = str:gsub('\n', '\\n')
    str = str:gsub('\r', '\\r')
    str = str:gsub('\t', '\\t')
    return str
end

-- Hook into every dissected packet
function tap.packet(pinfo, tvb, tapinfo)
    local src = tostring(pinfo.src)
    local dst = tostring(pinfo.dst)
    local proto = tostring(pinfo.cols.protocol)
    local info = tostring(pinfo.cols.info)

    -- Format packet metadata as JSON
    local json_str = string.format(
        '{"num":%d,"time":%.6f,"src":"%s","dst":"%s","proto":"%s","len":%d,"info":"%s"}',
        pinfo.number,
        pinfo.rel_ts,
        escape_json(src),
        escape_json(dst),
        escape_json(proto),
        pinfo.len,
        escape_json(info)
    )

    -- Open, append the JSON packet, and close immediately to prevent file locking
    local file = io.open(log_path, "a")
    if file then
        file:write(json_str .. "\n")
        file:flush()
        file:close()
    end
end

-- Called when a new capture session starts or is cleared
function tap.reset()
    local file = io.open(log_path, "w")
    if file then
        file:write("") -- Truncate log file
        file:close()
    end
end

-- Output confirmation to the Wireshark console/logs
print("[Web Stream Extension] Loaded. Logging packets to: " .. log_path)
