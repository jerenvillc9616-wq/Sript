--[[
    ╔══════════════════════════════════════════════════════════════════╗
    ║  LURAPH / LUARMOR / HUB SCRIPT DUMPER  v2.0                      ║
    ║  Companion untuk Claude Luraph Deobfuscator                      ║
    ║                                                                  ║
    ║  Kenapa v2:                                                      ║
    ║  v1 cuma hook loadstring/load — gagal capture Luarmor V4         ║
    ║  (MaxHub) karena Luarmor jalankan VM sendiri, tidak lewat        ║
    ║  loadstring. v2 tambah file I/O hook, HttpService namecall,      ║
    ║  global watcher untuk superflow_bytecode/_bsdata0, plus UI.      ║
    ╚══════════════════════════════════════════════════════════════════╝

    CARA PAKAI:
      1. Execute script ini di executor (paste full file)
      2. UI hijau muncul di kanan atas — "DUMPER ACTIVE"
      3. Execute target hub/script
      4. Tunggu beberapa menit — UI akan update live
      5. Tap "EXPORT" kalau sudah selesai (atau otomatis on leave game)
      6. File tersimpan di workspace/luraph_dump/

    YANG DI-CAPTURE:
      • loadstring / load                   — Luraph v11/v13/v14 scripts
      • readfile / isfile / listfiles       — Luarmor cache reads (MaxHub!)
      • game:HttpGet / HttpGetAsync         — initial remote fetches
      • HttpService:GetAsync / JSONDecode   — namecall dispatch
      • syn.request / request / http.request— Synapse/Krnl style
      • string.dump (opt-in)                — bytecode exfil
      • Global _G['superflow_bytecode']     — Luarmor VM bytecode (polled 1s)
      • Global _G['_bsdata0']               — Luarmor data table (polled 1s)
      • Global _G['script_key']             — any hub using key-auth
]]

--═══════════════ CONFIG ═══════════════════════════════════════════════
local CONFIG = {
    output_dir        = "luraph_dump",
    poll_interval     = 1.0,       -- second; interval watcher for globals
    min_capture_size  = 20,        -- skip payloads smaller than this
    max_capture_size  = 25 * 1024 * 1024,
    auto_stop_after   = 0,         -- 0 = unlimited
    hook_string_dump  = false,     -- noisy; enable kalau perlu bytecode
    ui_enable         = true,
    ui_max_rows       = 12,        -- rows shown in UI list
    verbose_console   = true,
    write_index_json  = true,
}

--═══════════════ ENV DETECTION ═════════════════════════════════════════
local function detect_executor()
    if identifyexecutor then
        local ok, name, ver = pcall(identifyexecutor)
        if ok then return tostring(name or "?"), tostring(ver or "?") end
    end
    -- Fallback fingerprints
    local tests = {
        {"Synapse X",   function() return syn and syn.protect_gui end},
        {"Krnl",        function() return KRNL_LOADED end},
        {"Fluxus",      function() return fluxus end},
        {"Script-Ware", function() return getgenv().isSentinelClosure end},
        {"Arceus X",    function() return getgenv().Arceus or getgenv().ARCEUSX end},
        {"Delta",       function() return getgenv().DELTA or getgenv().delta_require end},
        {"Codex",       function() return getgenv().Codex or getgenv().CODEX end},
        {"ProtoSmasher",function() return pebc_execute end},
        {"Hydrogen",    function() return getgenv().hydrogen end},
    }
    for _, t in ipairs(tests) do
        local ok, yes = pcall(t[2])
        if ok and yes then return t[1], "?" end
    end
    return "Unknown", "?"
end

local EXEC_NAME, EXEC_VER = detect_executor()

--═══════════════ API SHIMS (gracefully handle missing APIs) ════════════
local SHIM = {}
SHIM.writefile    = writefile or (syn and syn.write_file)
SHIM.readfile     = readfile  or (syn and syn.read_file)
SHIM.isfile       = isfile    or function() return false end
SHIM.listfiles    = listfiles or function() return {} end
SHIM.makefolder   = makefolder or (syn and syn.make_folder) or function() end
SHIM.delfile      = delfile or function() end
SHIM.hookfunction = hookfunction or hookfunc or (syn and syn.hook_function)
SHIM.getgenv      = getgenv or function() return _G end
SHIM.getrawmetatable = getrawmetatable
SHIM.setreadonly  = setreadonly or make_writeable
SHIM.getnamecallmethod = getnamecallmethod
SHIM.checkcaller  = checkcaller or function() return false end
SHIM.gethiddenproperty = gethiddenproperty

-- Missing API report (shown in UI)
local MISSING_APIS = {}
if not SHIM.writefile    then table.insert(MISSING_APIS, "writefile")    end
if not SHIM.hookfunction then table.insert(MISSING_APIS, "hookfunction") end
if not SHIM.getrawmetatable then table.insert(MISSING_APIS, "getrawmetatable") end
if not SHIM.getnamecallmethod then table.insert(MISSING_APIS, "getnamecallmethod") end

pcall(SHIM.makefolder, CONFIG.output_dir)

--═══════════════ STATE ═════════════════════════════════════════════════
local STATE = {
    version        = "2.0",
    executor       = EXEC_NAME .. " " .. EXEC_VER,
    started_at     = os.time(),
    captures       = {},       -- ordered list
    count          = 0,
    hook_fires     = {},       -- hook_name -> count
    hooks_installed = {},      -- hook_name -> true/false/err
    stopped        = false,
    globals_seen   = {},       -- key -> true
    missing_apis   = MISSING_APIS,
    write_errors   = 0,
}

SHIM.getgenv().LURAPH_DUMPER = STATE

--═══════════════ UTILS ═════════════════════════════════════════════════

local function fnv1a(s)
    if type(s) ~= "string" then return "00000000" end
    local h = 2166136261
    local len = math.min(#s, 131072)
    for i = 1, len do
        h = bit32.bxor(h, string.byte(s, i))
        h = (h * 16777619) % 0x100000000
    end
    return string.format("%08x", h)
end

local function clean_name(s)
    if type(s) ~= "string" or s == "" then return "anon" end
    s = s:gsub("[^%w%-_.]", "_"):sub(1, 48)
    if s == "" then return "anon" end
    return s
end

local function truncate(s, n)
    if type(s) ~= "string" then return tostring(s) end
    if #s <= n then return s end
    return s:sub(1, n) .. "..."
end

-- Detect obfuscator signature — updated from deobfuscator knowledge (sesi 9) +
-- Luarmor analysis from MAXHUB_LUARMOR_ANALYSIS.md
local function detect_signature(src)
    if type(src) ~= "string" or #src < 4 then
        return "NOT_STRING", 0
    end
    local len = #src

    -- Raw Lua bytecode
    if src:sub(1, 4) == "\27Lua" then return "RAW_BYTECODE", 95 end

    -- Luraph family (verified against decoders/lph_decoder.py)
    if src:find("LPH|", 1, true) then return "LURAPH_v11.x", 99 end
    if src:find("LPH+", 1, true) then return "LURAPH_v13.x", 99 end
    if src:find("by memcorrupt", 1, true) then
        if src:find("return(function(", 1, true) and len > 5000 then
            return "LURAPH_v14.x_state_machine", 90
        end
        return "LURAPH_unknown", 75
    end
    if src:find("G=({})", 1, true) and src:find("continue;", 1, true) then
        return "LURAPH_v11.3_indirect", 80
    end

    -- Luarmor V4 (from MaxHub static_content analysis — sesi 10)
    if src:find("Luarmor V4", 1, true) or src:find("luarmor.net", 1, true) then
        return "LUARMOR_V4_bootstrapper", 99
    end
    if src:find("superflow_bytecode", 1, true) then
        return "LUARMOR_V4_runtime", 95
    end
    if src:find("_bsdata0", 1, true) then
        return "LUARMOR_V4_payload", 90
    end
    -- Luarmor cache chunk pattern (very specific)
    if src:find('"init_fn"', 1, true) or src:find("script_key or getgenv().script_key", 1, true) then
        return "LUARMOR_cache_wrapper", 85
    end

    -- LuaArmor (older, different product)
    if src:find("luaarmor", 1, true) then return "LUAARMOR", 80 end

    -- Common protector markers
    if src:find("\\111\\115\\116\\105\\110\\103", 1, true) then
        return "PSU_obfuscator", 70
    end

    -- Heuristic: very long single-line script = likely obfuscated
    local first_line = src:match("^[^\n]*") or src
    if #first_line > 50000 then return "OBFUSCATED_LONG_LINE", 65 end
    if len > 100000 and src:find("loadstring", 1, true) then
        return "OBFUSCATED_WITH_LOADSTRING", 60
    end

    -- Entropy check on first 2KB
    local printable = 0
    local chunk_len = math.min(len, 2048)
    for i = 1, chunk_len do
        local b = string.byte(src, i)
        if b >= 32 and b < 127 then printable = printable + 1 end
    end
    local ratio = printable / chunk_len
    if ratio < 0.7 then return "HIGH_ENTROPY_BINARY", 50 end

    if len > 10000 then return "PLAIN_LUA_LARGE", 20 end
    return "PLAIN_LUA", 10
end

-- JSON pattern detection (for Luarmor cache files)
local function looks_like_luarmor_json(src)
    if type(src) ~= "string" then return false end
    -- Luarmor cache: [["<272-hex>",...], "<chunk>", "<chunk>", ...]
    -- Quick pattern: starts with [[" and first item is 272-char hex
    local m = src:match('^%s*%[%s*%[%s*"([%x]+)"')
    return m ~= nil and #m == 272
end

local function caller_info(level)
    local ok, info = pcall(debug.getinfo, (level or 1) + 1, "Sln")
    if not ok or not info then return "unknown" end
    local src = info.short_src or info.source or "?"
    src = src:gsub("^=", ""):gsub("^@", "")
    if #src > 80 then src = "..." .. src:sub(-77) end
    return string.format("%s:%s",
        src, tostring(info.currentline or "?"))
end

--═══════════════ CAPTURE CORE ══════════════════════════════════════════

-- Ring buffer dedup: don't capture same hash twice
local SEEN_HASHES = {}

local function write_safe(path, content)
    if not SHIM.writefile then
        STATE.write_errors = STATE.write_errors + 1
        return false, "writefile unavailable"
    end
    local ok, err = pcall(SHIM.writefile, path, content)
    if not ok then
        STATE.write_errors = STATE.write_errors + 1
        return false, tostring(err):sub(1, 100)
    end
    return true
end

local function do_capture(payload, source_tag, extra)
    if STATE.stopped then return end
    if CONFIG.auto_stop_after > 0 and STATE.count >= CONFIG.auto_stop_after then
        STATE.stopped = true
        return
    end

    -- Track hook fires regardless of success
    STATE.hook_fires[source_tag] = (STATE.hook_fires[source_tag] or 0) + 1

    local ptype = type(payload)
    local payload_str

    if ptype == "string" then
        payload_str = payload
    elseif ptype == "table" then
        -- Can happen for HttpService response table, _bsdata0, etc.
        local ok, enc = pcall(function()
            local parts = {"{"}
            for k, v in pairs(payload) do
                local tk = type(k)
                local tv = type(v)
                local ks = tostring(k)
                local vs
                if tv == "string" then vs = string.format("%q", truncate(v, 4096))
                elseif tv == "number" or tv == "boolean" then vs = tostring(v)
                else vs = "<" .. tv .. ">"
                end
                table.insert(parts, "  [" .. ks .. "] = " .. vs .. ",")
            end
            table.insert(parts, "}")
            return table.concat(parts, "\n")
        end)
        payload_str = ok and enc or tostring(payload)
    else
        payload_str = tostring(payload)
    end

    local len = #payload_str
    if len < CONFIG.min_capture_size then return end
    if len > CONFIG.max_capture_size then
        if CONFIG.verbose_console then
            warn(string.format("[DUMPER] Skip oversized (%.1f MB) from %s", len/1048576, source_tag))
        end
        return
    end

    local hash = fnv1a(payload_str)
    if SEEN_HASHES[hash] then
        -- Already captured this exact content; increment reference counter
        local prev = SEEN_HASHES[hash]
        prev.refs = prev.refs + 1
        return
    end

    STATE.count = STATE.count + 1
    local idx = STATE.count
    local sig, confidence = detect_signature(payload_str)
    local ts = os.time()

    local name_hint = clean_name(extra and extra.name)
    local filename = string.format("%s/cap%03d_%s_%s_%s.txt",
        CONFIG.output_dir, idx, sig:gsub("[^%w]", ""), name_hint, hash)

    local header = string.format([[-- ╔══════════════════════════════════════════════════════════════╗
-- ║  DUMPER v%s — CAPTURE #%03d                                    ║
-- ╠══════════════════════════════════════════════════════════════╣
-- ║ Timestamp    : %-45s ║
-- ║ Executor     : %-45s ║
-- ║ Hook source  : %-45s ║
-- ║ Caller       : %-45s ║
-- ║ Name/URL     : %-45s ║
-- ║ Length       : %-10d bytes                                   ║
-- ║ Signature    : %-33s (conf=%d%%)    ║
-- ║ Hash FNV-1a  : %-45s ║
-- ╚══════════════════════════════════════════════════════════════╝
-- 
-- Kirim file ini ke Claude:
--   • Signature LURAPH_*      → pipeline deobfuscator sesi 9+
--   • Signature LUARMOR_V4_*  → butuh pipeline Luarmor (Phase 1 quick decode)
--   • Signature LUAARMOR      → queued, belum ada pipeline
--   • Signature PLAIN_LUA     → sudah siap baca

]],
        STATE.version, idx,
        os.date("%Y-%m-%d %H:%M:%S", ts),
        truncate(STATE.executor, 45),
        truncate(source_tag, 45),
        truncate((extra and extra.caller) or "unknown", 45),
        truncate((extra and extra.name) or "(none)", 45),
        len,
        truncate(sig, 33),
        confidence,
        hash
    )

    local body
    if ptype == "string" then
        body = payload_str
    else
        body = "-- [NON-STRING captured, type=" .. ptype .. "]\n" .. payload_str
    end

    local write_ok, write_err = write_safe(filename, header .. body)

    local meta = {
        index = idx,
        hook = source_tag,
        timestamp = ts,
        length = len,
        signature = sig,
        confidence = confidence,
        hash = hash,
        filename = filename,
        wrote_ok = write_ok,
        write_error = write_err,
        name = (extra and extra.name) or nil,
        caller = (extra and extra.caller) or nil,
        refs = 1,
    }
    STATE.captures[idx] = meta
    SEEN_HASHES[hash] = meta

    if CONFIG.verbose_console then
        local status = write_ok and "OK" or ("ERR:" .. (write_err or "?"))
        print(string.format("[DUMP] #%03d %-28s %-22s %8d B %s",
            idx, truncate(source_tag, 28), truncate(sig, 22), len, status))
    end
end

--═══════════════ HOOK INSTALLER HELPER ═════════════════════════════════

-- Returns the hooked-original; records install success in STATE
local function install_hook(target_fn, replacement, label, fallback_setter)
    if not target_fn then
        STATE.hooks_installed[label] = "missing"
        return nil
    end
    -- Try hookfunction first
    if SHIM.hookfunction then
        local ok, old = pcall(SHIM.hookfunction, target_fn, replacement)
        if ok and old then
            STATE.hooks_installed[label] = "hooked"
            return old
        end
    end
    -- Fallback: global replace
    if fallback_setter then
        local ok = pcall(fallback_setter, replacement)
        if ok then
            STATE.hooks_installed[label] = "fallback"
            return target_fn
        end
    end
    STATE.hooks_installed[label] = "failed"
    return target_fn
end

--═══════════════ LAYER 1: loadstring / load ═══════════════════════════

local orig_loadstring = loadstring
local orig_load = load

if orig_loadstring then
    local function new_loadstring(source, chunkname, ...)
        do_capture(source, "loadstring", {
            name = chunkname,
            caller = caller_info(2),
        })
        return orig_loadstring(source, chunkname, ...)
    end
    orig_loadstring = install_hook(orig_loadstring, new_loadstring, "loadstring",
        function(fn) SHIM.getgenv().loadstring = fn end) or orig_loadstring
end

if orig_load then
    local function new_load(source, chunkname, mode, env, ...)
        if type(source) == "string" then
            do_capture(source, "load", {
                name = chunkname, caller = caller_info(2),
            })
        else
            -- Function-based load: we can't capture without consuming iterator
            STATE.hook_fires["load(fn)"] = (STATE.hook_fires["load(fn)"] or 0) + 1
        end
        return orig_load(source, chunkname, mode, env, ...)
    end
    orig_load = install_hook(orig_load, new_load, "load",
        function(fn) SHIM.getgenv().load = fn end) or orig_load
end

--═══════════════ LAYER 2: File I/O (critical for Luarmor cache!) ═══════

local orig_readfile = SHIM.readfile
local orig_isfile   = SHIM.isfile
local orig_listfiles = SHIM.listfiles

if orig_readfile then
    local function new_readfile(path, ...)
        local result = orig_readfile(path, ...)
        if type(result) == "string" and #result >= CONFIG.min_capture_size then
            -- Detect Luarmor cache reads specifically
            local tag = "readfile"
            if type(path) == "string" and path:match("static_content") then
                tag = "readfile(luarmor_cache)"
            elseif type(path) == "string" and path:match("%.json$") and looks_like_luarmor_json(result) then
                tag = "readfile(luarmor_cache)"
            end
            do_capture(result, tag, {
                name = tostring(path), caller = caller_info(2),
            })
        end
        return result
    end
    install_hook(orig_readfile, new_readfile, "readfile",
        function(fn) SHIM.getgenv().readfile = fn end)
end

if orig_listfiles then
    local function new_listfiles(path, ...)
        local result = orig_listfiles(path, ...)
        -- If listing static_content, that's a Luarmor cache signal
        if type(path) == "string" and path:match("static_content") then
            STATE.hook_fires["listfiles(luarmor_cache_dir)"] =
                (STATE.hook_fires["listfiles(luarmor_cache_dir)"] or 0) + 1
            -- Auto-capture full cache listing as metadata
            if type(result) == "table" then
                local listing = table.concat(result, "\n")
                do_capture(listing, "listfiles(luarmor_cache_dir)", {
                    name = tostring(path), caller = caller_info(2),
                })
            end
        end
        return result
    end
    install_hook(orig_listfiles, new_listfiles, "listfiles",
        function(fn) SHIM.getgenv().listfiles = fn end)
end

--═══════════════ LAYER 3: HttpService namecall (Roblox dispatch) ═══════

if SHIM.getrawmetatable and SHIM.hookfunction and SHIM.getnamecallmethod then
    local ok_mt, game_mt = pcall(SHIM.getrawmetatable, game)
    if ok_mt and game_mt then
        if SHIM.setreadonly then pcall(SHIM.setreadonly, game_mt, false) end

        local orig_namecall = game_mt.__namecall
        if orig_namecall then
            local new_namecall = function(self, ...)
                local method = SHIM.getnamecallmethod()
                local args = {...}
                local result = orig_namecall(self, ...)

                -- HttpGet / HttpGetAsync: remote script fetch
                if method == "HttpGet" or method == "HttpGetAsync" then
                    if type(result) == "string" and #result >= CONFIG.min_capture_size then
                        do_capture(result, method, {
                            name = tostring(args[1]):gsub("https?://",""):sub(1, 60),
                            caller = caller_info(2),
                        })
                    end
                -- GetAsync (HttpService): also returns strings
                elseif method == "GetAsync" and type(result) == "string"
                       and #result >= CONFIG.min_capture_size then
                    do_capture(result, "HttpService:GetAsync", {
                        name = tostring(args[1]):sub(1, 60),
                        caller = caller_info(2),
                    })
                -- JSONDecode: Luarmor V4 chunk parsing!
                elseif method == "JSONDecode" and type(args[1]) == "string"
                       and #args[1] >= CONFIG.min_capture_size then
                    -- Capture the input JSON — this is where Luarmor cache chunks come through
                    if looks_like_luarmor_json(args[1]) then
                        do_capture(args[1], "JSONDecode(luarmor)", {
                            name = "parsed_cache_chunk",
                            caller = caller_info(2),
                        })
                    end
                end

                return result
            end

            local ok_hook, old_nc = pcall(SHIM.hookfunction, orig_namecall, new_namecall)
            STATE.hooks_installed["__namecall"] = ok_hook and "hooked" or "failed"
        end

        if SHIM.setreadonly then pcall(SHIM.setreadonly, game_mt, true) end
    else
        STATE.hooks_installed["__namecall"] = "no_metatable"
    end
else
    STATE.hooks_installed["__namecall"] = "api_missing"
end

--═══════════════ LAYER 4: syn.request / request / http.request ═════════

local function hook_request_style(fn, label)
    if type(fn) ~= "function" then return end
    local wrapper = function(opts, ...)
        local resp = fn(opts, ...)
        local body = type(resp) == "table" and (resp.Body or resp.body) or nil
        if type(body) == "string" and #body >= CONFIG.min_capture_size then
            local url = type(opts) == "table" and (opts.Url or opts.url) or "?"
            do_capture(body, label, {
                name = tostring(url):gsub("https?://",""):sub(1, 60),
                caller = caller_info(2),
            })
        end
        return resp
    end
    if SHIM.hookfunction then
        pcall(SHIM.hookfunction, fn, wrapper)
        return wrapper
    end
    return wrapper
end

if syn and syn.request then
    local w = hook_request_style(syn.request, "syn.request")
    if w and not SHIM.hookfunction then syn.request = w end
    STATE.hooks_installed["syn.request"] = w and "hooked" or "missing"
end

do
    local r = SHIM.getgenv().request or SHIM.getgenv().http_request
    if r then
        local w = hook_request_style(r, "request")
        if w and not SHIM.hookfunction then SHIM.getgenv().request = w end
        STATE.hooks_installed["request"] = w and "hooked" or "missing"
    end
end

if http and http.request then
    local w = hook_request_style(http.request, "http.request")
    if w and not SHIM.hookfunction then http.request = w end
    STATE.hooks_installed["http.request"] = w and "hooked" or "missing"
end

--═══════════════ LAYER 5: string.dump (opt-in) ═════════════════════════

if CONFIG.hook_string_dump and string.dump then
    local orig_dump = string.dump
    local function new_dump(fn, strip, ...)
        local ok, result = pcall(orig_dump, fn, strip, ...)
        if ok and type(result) == "string" then
            do_capture(result, "string.dump", {
                name = "bytecode_out",
                caller = caller_info(2),
            })
            return result
        end
        error(result, 2)
    end
    if SHIM.hookfunction then
        pcall(SHIM.hookfunction, string.dump, new_dump)
    else
        string.dump = new_dump
    end
    STATE.hooks_installed["string.dump"] = "hooked"
end

--═══════════════ LAYER 6: Global watcher (Luarmor superflow detection) ═

local WATCHED_GLOBALS = {
    "superflow_bytecode",  -- Luarmor V4 VM payload
    "_bsdata0",            -- Luarmor V4 data table
    "_bsdata1", "_bsdata2", "_bsdata3",
    "script_key",          -- generic hub key auth
    "LPH_String",          -- Luraph exposed helper (rare)
}

local function global_watcher()
    for _, key in ipairs(WATCHED_GLOBALS) do
        if not STATE.globals_seen[key] then
            local v = SHIM.getgenv()[key] or rawget(_G, key)
            if v ~= nil then
                STATE.globals_seen[key] = true
                local tag = "global[" .. key .. "]"
                do_capture(v, tag, {
                    name = key,
                    caller = "global_watcher",
                })
            end
        end
    end
end

-- Start polling in background
task.spawn(function()
    while not STATE.stopped do
        pcall(global_watcher)
        task.wait(CONFIG.poll_interval)
    end
end)

--═══════════════ PUBLIC API ════════════════════════════════════════════

function STATE:stop()
    self.stopped = true
    self:export()
    print("[DUMPER] Stopped. Total captures:", self.count)
end

function STATE:export()
    if not SHIM.writefile then
        warn("[DUMPER] Cannot export: writefile unavailable")
        return
    end
    -- Summary text
    local lines = {
        "═══════════════════════════════════════════════════════════════════",
        "  DUMPER v" .. self.version .. " — SUMMARY",
        "═══════════════════════════════════════════════════════════════════",
        "",
        string.format("Executor       : %s", self.executor),
        string.format("Started        : %s", os.date("%Y-%m-%d %H:%M:%S", self.started_at)),
        string.format("Ended          : %s", os.date("%Y-%m-%d %H:%M:%S")),
        string.format("Duration       : %d s", os.time() - self.started_at),
        string.format("Captures total : %d", self.count),
        string.format("Write errors   : %d", self.write_errors),
        "",
        "─── Hooks status ──────────────────────────────────────────────────",
    }
    for hook, status in pairs(self.hooks_installed) do
        table.insert(lines, string.format("  %-25s : %s", hook, status))
    end

    table.insert(lines, "")
    table.insert(lines, "─── Hook fire counts ──────────────────────────────────────────────")
    for hook, n in pairs(self.hook_fires) do
        table.insert(lines, string.format("  %-25s : %d fires", hook, n))
    end

    table.insert(lines, "")
    table.insert(lines, "─── Missing APIs ──────────────────────────────────────────────────")
    if #self.missing_apis == 0 then
        table.insert(lines, "  (none — executor fully supported)")
    else
        for _, api in ipairs(self.missing_apis) do
            table.insert(lines, "  ✗ " .. api)
        end
    end

    table.insert(lines, "")
    table.insert(lines, "─── Captures ──────────────────────────────────────────────────────")
    for _, m in ipairs(self.captures) do
        table.insert(lines, string.format(
            "#%03d [refs=%d] %-26s | %-24s | %8d B | %s",
            m.index, m.refs or 1, truncate(m.hook, 26),
            truncate(m.signature, 24), m.length,
            m.filename or "(no file)"
        ))
    end

    table.insert(lines, "")
    table.insert(lines, "Tips:")
    table.insert(lines, "  • Kirim file cap*_LURAPH*.txt ke Claude → pipeline deobfuscator sesi 9+")
    table.insert(lines, "  • Kirim file cap*_LUARMOR*.txt ke Claude → pipeline Luarmor Phase 1")
    table.insert(lines, "  • File cap*_PLAIN_LUA*.txt sudah readable")

    local summary = table.concat(lines, "\n")
    pcall(SHIM.writefile, CONFIG.output_dir .. "/_SUMMARY.txt", summary)

    -- Machine-readable index JSON
    if CONFIG.write_index_json then
        local json_parts = {'{"version":"' .. self.version .. '","executor":"' .. self.executor:gsub('"', '\\"') .. '","count":' .. self.count .. ',"captures":['}
        for i, m in ipairs(self.captures) do
            if i > 1 then table.insert(json_parts, ",") end
            table.insert(json_parts, string.format(
                '{"i":%d,"hook":"%s","sig":"%s","conf":%d,"len":%d,"hash":"%s","file":"%s","refs":%d}',
                m.index, m.hook:gsub('"','\\"'), m.signature:gsub('"','\\"'),
                m.confidence or 0, m.length, m.hash,
                (m.filename or ""):gsub('"','\\"'), m.refs or 1
            ))
        end
        table.insert(json_parts, ']}')
        pcall(SHIM.writefile, CONFIG.output_dir .. "/_INDEX.json", table.concat(json_parts, ""))
    end

    print("[DUMPER] Export done: " .. CONFIG.output_dir .. "/_SUMMARY.txt")
end

function STATE:status()
    print(string.format("[DUMPER] %s | %d captures | %d hooks | %d errs | elapsed %ds",
        self.stopped and "STOPPED" or "ACTIVE",
        self.count,
        (function() local n=0 for _ in pairs(self.hooks_installed) do n=n+1 end return n end)(),
        self.write_errors,
        os.time() - self.started_at))
    for _, m in ipairs(self.captures) do
        print(string.format("  #%03d %-26s %-22s %8d B", m.index,
            truncate(m.hook, 26), truncate(m.signature, 22), m.length))
    end
end

function STATE:clear()
    self.captures = {}
    self.count = 0
    SEEN_HASHES = {}
    print("[DUMPER] Captures cleared (files di workspace TIDAK dihapus)")
end

-- Auto-export saat game close
pcall(function()
    game:BindToClose(function()
        if not STATE.stopped then STATE:export() end
    end)
end)

--═══════════════ UI LAYER ═════════════════════════════════════════════

local function build_ui()
    if not CONFIG.ui_enable then return end
    local ok, err = pcall(function()
        local CoreGui = game:GetService("CoreGui")
        local Players = game:GetService("Players")
        local LocalPlayer = Players.LocalPlayer

        -- Remove old instance if any
        local old = CoreGui:FindFirstChild("LuraphDumperUI")
           or (LocalPlayer and LocalPlayer:FindFirstChild("PlayerGui")
               and LocalPlayer.PlayerGui:FindFirstChild("LuraphDumperUI"))
        if old then old:Destroy() end

        local gui = Instance.new("ScreenGui")
        gui.Name = "LuraphDumperUI"
        gui.ResetOnSpawn = false
        gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
        if syn and syn.protect_gui then
            pcall(syn.protect_gui, gui)
            gui.Parent = CoreGui
        elseif gethui then
            gui.Parent = gethui()
        else
            local ok2 = pcall(function() gui.Parent = CoreGui end)
            if not ok2 and LocalPlayer then gui.Parent = LocalPlayer.PlayerGui end
        end

        -- Main frame
        local frame = Instance.new("Frame")
        frame.Name = "Main"
        frame.Size = UDim2.new(0, 340, 0, 280)
        frame.Position = UDim2.new(1, -350, 0, 10)
        frame.BackgroundColor3 = Color3.fromRGB(18, 18, 22)
        frame.BorderSizePixel = 0
        frame.Active = true
        frame.Draggable = true
        frame.Parent = gui

        local corner = Instance.new("UICorner", frame)
        corner.CornerRadius = UDim.new(0, 6)

        local stroke = Instance.new("UIStroke", frame)
        stroke.Color = Color3.fromRGB(0, 200, 100)
        stroke.Thickness = 1.5

        -- Title
        local title = Instance.new("TextLabel")
        title.Name = "Title"
        title.Size = UDim2.new(1, -10, 0, 24)
        title.Position = UDim2.new(0, 5, 0, 4)
        title.BackgroundTransparency = 1
        title.Text = "🟢 DUMPER v2.0 — ACTIVE"
        title.TextColor3 = Color3.fromRGB(0, 220, 110)
        title.Font = Enum.Font.Code
        title.TextSize = 14
        title.TextXAlignment = Enum.TextXAlignment.Left
        title.Parent = frame

        -- Executor info
        local exec = Instance.new("TextLabel")
        exec.Size = UDim2.new(1, -10, 0, 16)
        exec.Position = UDim2.new(0, 5, 0, 26)
        exec.BackgroundTransparency = 1
        exec.Text = STATE.executor
        exec.TextColor3 = Color3.fromRGB(150, 150, 160)
        exec.Font = Enum.Font.Code
        exec.TextSize = 11
        exec.TextXAlignment = Enum.TextXAlignment.Left
        exec.Parent = frame

        -- Stats row
        local stats = Instance.new("TextLabel")
        stats.Name = "Stats"
        stats.Size = UDim2.new(1, -10, 0, 16)
        stats.Position = UDim2.new(0, 5, 0, 44)
        stats.BackgroundTransparency = 1
        stats.Text = "Captures: 0 | Hooks: 0 | Errs: 0"
        stats.TextColor3 = Color3.fromRGB(200, 200, 210)
        stats.Font = Enum.Font.Code
        stats.TextSize = 11
        stats.TextXAlignment = Enum.TextXAlignment.Left
        stats.Parent = frame

        -- Capture list
        local listFrame = Instance.new("ScrollingFrame")
        listFrame.Name = "List"
        listFrame.Size = UDim2.new(1, -10, 1, -100)
        listFrame.Position = UDim2.new(0, 5, 0, 64)
        listFrame.BackgroundColor3 = Color3.fromRGB(12, 12, 16)
        listFrame.BorderSizePixel = 0
        listFrame.ScrollBarThickness = 4
        listFrame.CanvasSize = UDim2.new(0, 0, 0, 0)
        listFrame.AutomaticCanvasSize = Enum.AutomaticSize.Y
        listFrame.Parent = frame

        local listCorner = Instance.new("UICorner", listFrame)
        listCorner.CornerRadius = UDim.new(0, 4)

        local layout = Instance.new("UIListLayout", listFrame)
        layout.SortOrder = Enum.SortOrder.LayoutOrder
        layout.Padding = UDim.new(0, 2)

        local padding = Instance.new("UIPadding", listFrame)
        padding.PaddingTop = UDim.new(0, 4)
        padding.PaddingLeft = UDim.new(0, 6)

        -- Button row
        local btnRow = Instance.new("Frame")
        btnRow.Size = UDim2.new(1, -10, 0, 28)
        btnRow.Position = UDim2.new(0, 5, 1, -32)
        btnRow.BackgroundTransparency = 1
        btnRow.Parent = frame

        local function make_btn(text, x, width, color)
            local b = Instance.new("TextButton")
            b.Size = UDim2.new(0, width, 1, 0)
            b.Position = UDim2.new(0, x, 0, 0)
            b.BackgroundColor3 = color
            b.Text = text
            b.TextColor3 = Color3.new(1, 1, 1)
            b.Font = Enum.Font.Code
            b.TextSize = 12
            b.BorderSizePixel = 0
            local c = Instance.new("UICorner", b)
            c.CornerRadius = UDim.new(0, 4)
            b.Parent = btnRow
            return b
        end

        local exportBtn = make_btn("EXPORT", 0, 75, Color3.fromRGB(40, 120, 200))
        local statusBtn = make_btn("STATUS", 80, 75, Color3.fromRGB(80, 80, 100))
        local clearBtn  = make_btn("CLEAR",  160, 65, Color3.fromRGB(150, 100, 40))
        local stopBtn   = make_btn("STOP",   230, 65, Color3.fromRGB(180, 50, 50))

        exportBtn.MouseButton1Click:Connect(function() STATE:export() end)
        statusBtn.MouseButton1Click:Connect(function() STATE:status() end)
        clearBtn.MouseButton1Click:Connect(function()
            STATE:clear()
            for _, child in ipairs(listFrame:GetChildren()) do
                if child:IsA("TextLabel") then child:Destroy() end
            end
        end)
        stopBtn.MouseButton1Click:Connect(function()
            STATE:stop()
            title.Text = "🔴 DUMPER v2.0 — STOPPED"
            title.TextColor3 = Color3.fromRGB(200, 50, 50)
            stroke.Color = Color3.fromRGB(200, 50, 50)
        end)

        -- Color by signature family
        local function sig_color(sig)
            if sig:find("LURAPH") then return Color3.fromRGB(255, 200, 80) end
            if sig:find("LUARMOR") then return Color3.fromRGB(255, 120, 180) end
            if sig:find("LUAARMOR") then return Color3.fromRGB(200, 100, 255) end
            if sig:find("BYTECODE") then return Color3.fromRGB(100, 200, 255) end
            if sig:find("PLAIN") then return Color3.fromRGB(120, 220, 120) end
            if sig:find("ENTROPY") or sig:find("OBFUSCATED") then return Color3.fromRGB(255, 160, 80) end
            return Color3.fromRGB(180, 180, 180)
        end

        -- Live update
        local last_seen = 0
        local function refresh()
            local hooks_ok = 0
            for _, s in pairs(STATE.hooks_installed) do
                if s == "hooked" or s == "fallback" then hooks_ok = hooks_ok + 1 end
            end
            stats.Text = string.format("Captures: %d | Hooks: %d/%d | Errs: %d",
                STATE.count, hooks_ok,
                (function() local n=0 for _ in pairs(STATE.hooks_installed) do n=n+1 end return n end)(),
                STATE.write_errors)

            -- Append new capture rows
            while last_seen < STATE.count do
                last_seen = last_seen + 1
                local m = STATE.captures[last_seen]
                if m then
                    local row = Instance.new("TextLabel")
                    row.Size = UDim2.new(1, -12, 0, 14)
                    row.BackgroundTransparency = 1
                    row.Text = string.format("#%03d %s · %s · %dB",
                        m.index, truncate(m.signature, 20), truncate(m.hook, 16), m.length)
                    row.TextColor3 = sig_color(m.signature)
                    row.Font = Enum.Font.Code
                    row.TextSize = 10
                    row.TextXAlignment = Enum.TextXAlignment.Left
                    row.LayoutOrder = last_seen
                    row.Parent = listFrame
                end
            end
        end

        task.spawn(function()
            while gui.Parent do
                pcall(refresh)
                task.wait(0.5)
            end
        end)
    end)
    if not ok then
        warn("[DUMPER] UI setup failed: " .. tostring(err))
    end
end

build_ui()

--═══════════════ STARTUP BANNER ════════════════════════════════════════
print("╔══════════════════════════════════════════════════════════════╗")
print(string.format("║ DUMPER v%-4s aktif pada %-37s ║", STATE.version, STATE.executor))
print("║                                                              ║")

local hook_count = 0
local hook_ok = 0
for _, s in pairs(STATE.hooks_installed) do
    hook_count = hook_count + 1
    if s == "hooked" or s == "fallback" then hook_ok = hook_ok + 1 end
end
print(string.format("║ Hooks installed: %d / %d                                     ║",
    hook_ok, hook_count))
for hook, status in pairs(STATE.hooks_installed) do
    print(string.format("║   %-25s : %-30s ║", truncate(hook, 25), truncate(status, 30)))
end

print("║                                                              ║")
if #STATE.missing_apis > 0 then
    print("║ ⚠ Missing APIs (degraded capture):                          ║")
    for _, api in ipairs(STATE.missing_apis) do
        print(string.format("║   ✗ %-56s ║", api))
    end
else
    print("║ ✓ All critical APIs available                                ║")
end

print("║                                                              ║")
print(string.format("║ Output folder: workspace/%-37s ║", CONFIG.output_dir))
print("║ UI: panel hijau di kanan atas screen                        ║")
print("║                                                              ║")
print("║ Console commands:                                           ║")
print("║   getgenv().LURAPH_DUMPER:status()    — list captures       ║")
print("║   getgenv().LURAPH_DUMPER:export()    — write summary       ║")
print("║   getgenv().LURAPH_DUMPER:stop()      — stop + export       ║")
print("║   getgenv().LURAPH_DUMPER:clear()     — reset counters      ║")
print("║                                                              ║")
print("║ Sekarang execute target hub kamu.                           ║")
print("╚══════════════════════════════════════════════════════════════╝")
