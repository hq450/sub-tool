const std = @import("std");
const builtin = @import("builtin");
const c_regex = @cImport({
    @cInclude("regex.h");
});

const app_version = "0.1.56";
const max_input_size = 64 * 1024 * 1024;

const Command = enum {
    inspect,
    parse_uri_lines,
    compare_fancyss,
    summary,
    extract_dns,
    filter_xray_retired,
    filter_nodes,
    hash_nodes,
    compare_files,
    normalize_manual,
    jsonl_meta,
    parse_xdrive,
    version,
};

const DiffFormat = enum {
    tsv,
    log,
};

const OutputFormat = enum {
    normalized,
    fancyss,

    fn name(self: OutputFormat) []const u8 {
        return switch (self) {
            .normalized => "normalized",
            .fancyss => "fancyss",
        };
    }
};

const LogLevel = enum {
    none,
    summary,
    verbose,
};

const InputKind = enum {
    empty,
    uri_lines,
    base64_uri_lines,
    ssep_envelope,
    html_login,
    html_redirect,
    html_page,
    clash_yaml,
    wireguard_conf,
    json_error,
    json,
    text_error,
    gzip,
    unknown,

    fn name(self: InputKind) []const u8 {
        return switch (self) {
            .empty => "empty",
            .uri_lines => "uri-lines",
            .base64_uri_lines => "base64-uri-lines",
            .ssep_envelope => "ssep-envelope",
            .html_login => "html-login",
            .html_redirect => "html-redirect",
            .html_page => "html-page",
            .clash_yaml => "clash-yaml",
            .wireguard_conf => "wireguard-conf",
            .json_error => "json-error",
            .json => "json",
            .text_error => "text-error",
            .gzip => "gzip",
            .unknown => "unknown",
        };
    }
};

const Options = struct {
    command: Command,
    input: ?[]const u8 = null,
    old_input: ?[]const u8 = null,
    new_input: ?[]const u8 = null,
    output: ?[]const u8 = null,
    compare_with: ?[]const u8 = null,
    diff_output: ?[]const u8 = null,
    diff_summary_output: ?[]const u8 = null,
    diff_format: DiffFormat = .tsv,
    summary_output: ?[]const u8 = null,
    shell_summary_output: ?[]const u8 = null,
    node_log_output: ?[]const u8 = null,
    meta_action: ?[]const u8 = null,
    group_hash: ?[]const u8 = null,
    exclude_pattern: ?[]const u8 = null,
    include_pattern: ?[]const u8 = null,
    group: ?[]const u8 = null,
    source_tag: ?[]const u8 = null,
    profile_id: ?[]const u8 = null,
    source_url_hash: ?[]const u8 = null,
    airport_identity: ?[]const u8 = null,
    source_scope: ?[]const u8 = null,
    reuse_ids_from: ?[]const u8 = null,
    keep_info_node: bool = false,
    include_raw: bool = false,
    format: OutputFormat = .normalized,
    mode: ?[]const u8 = null,
    pkg_type: ?[]const u8 = null,
    sub_ai_force: bool = false,
    force_secure: bool = false,
    hy2_up: ?[]const u8 = null,
    hy2_dl: ?[]const u8 = null,
    hy2_tfo_switch: ?[]const u8 = null,
    hy2_cg_opt: ?[]const u8 = null,
    log_level: LogLevel = .none,
    log_output: ?[]const u8 = null,
    dns_key: ?[]const u8 = null,
    private_only: bool = false,
    skip_output: ?[]const u8 = null,
    warn_output: ?[]const u8 = null,
};

const anytls_option_specs = [_]struct { field: []const u8, name: []const u8, min: u32, max: u32 }{
    .{ .field = "no_reuse", .name = "disable-reuse", .min = 0, .max = 1 },
    .{ .field = "dial_timeout", .name = "dial-timeout", .min = 1, .max = 3600 },
    .{ .field = "idle_check", .name = "idle-session-check-interval", .min = 6, .max = 86400 },
    .{ .field = "idle_timeout", .name = "idle-session-timeout", .min = 6, .max = 86400 },
    .{ .field = "min_idle", .name = "min-idle-session", .min = 0, .max = 32 },
};
const AnyTlsOptions = struct {
    no_reuse: ?u32 = null,
    dial_timeout: ?u32 = null,
    idle_check: ?u32 = null,
    idle_timeout: ?u32 = null,
    min_idle: ?u32 = null,
    fn set(self: *AnyTlsOptions, key: []const u8, value: []const u8) !bool {
        inline for (anytls_option_specs) |opt| {
            if (std.ascii.eqlIgnoreCase(key, opt.name)) {
                if (value.len == 0) return true;
                if (comptime std.mem.eql(u8, opt.field, "no_reuse")) {
                    if (stringInAnyTls(value, &.{ "1", "true", "yes", "on" })) self.no_reuse = 1 else if (stringInAnyTls(value, &.{ "0", "false", "no", "off" })) self.no_reuse = null else return error.InvalidUri;
                } else {
                    const digits = value;
                    const text = if (!std.mem.eql(u8, opt.field, "min_idle") and std.mem.endsWith(u8, digits, "s")) digits[0 .. digits.len - 1] else digits;
                    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidUri;
                    const n = std.fmt.parseUnsigned(u32, text, 10) catch return error.InvalidUri;
                    if (n < opt.min or n > opt.max) return error.InvalidUri;
                    @field(self, opt.field) = n;
                }
                return true;
            }
        }
        return false;
    }
    fn present(self: AnyTlsOptions) bool {
        inline for (anytls_option_specs) |opt| {
            if (@field(self, opt.field) != null) return true;
        }
        return false;
    }
};
fn stringInAnyTls(v: []const u8, choices: []const []const u8) bool {
    for (choices) |c| {
        if (std.ascii.eqlIgnoreCase(v, c)) return true;
    }
    return false;
}

const NormalizedNode = struct {
    anytls_options: ?AnyTlsOptions = null,
    scheme: []const u8,
    name: []const u8,
    server: []const u8,
    port: u16,
    xhttp_extra: ?[]const u8 = null,
    finalmask: ?[]const u8 = null,
    hy2_ports: ?[]const u8 = null,
    hy2_hop_interval: ?u31 = null,
    mieru_port_range: ?[]const u8 = null,
    mieru_transport: ?[]const u8 = null,
    mieru_mux: ?[]const u8 = null,
    mieru_handshake: ?[]const u8 = null,
    mieru_mtu: ?u16 = null,
    mieru_tp: ?[]const u8 = null,
    wg_secret_key: ?[]const u8 = null,
    wg_public_key: ?[]const u8 = null,
    wg_preshared_key: ?[]const u8 = null,
    wg_address: ?[]const u8 = null,
    wg_reserved: ?[]const u8 = null,
    wg_mtu: ?u16 = null,
    wg_keepalive: ?u32 = null,
    wg_allowed_ips: ?[]const u8 = null,
    wg_remote_dns: ?[]const u8 = null,

    group: ?[]const u8 = null,
    source_tag: ?[]const u8 = null,
    protocol: ?[]const u8 = null,
    method: ?[]const u8 = null,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    uuid: ?[]const u8 = null,
    network: ?[]const u8 = null,
    transport_mode: ?[]const u8 = null,
    security: ?[]const u8 = null,
    host: ?[]const u8 = null,
    path: ?[]const u8 = null,
    sni: ?[]const u8 = null,
    flow: ?[]const u8 = null,
    obfs: ?[]const u8 = null,
    obfs_host: ?[]const u8 = null,
    obfs_password: ?[]const u8 = null,
    protocol_param: ?[]const u8 = null,
    alpn: ?[]const u8 = null,
    congestion_control: ?[]const u8 = null,
    udp_relay_mode: ?[]const u8 = null,
    disable_sni: ?bool = null,
    zero_rtt_handshake: ?bool = null,
    fingerprint: ?[]const u8 = null,
    public_key: ?[]const u8 = null,
    short_id: ?[]const u8 = null,
    spider_x: ?[]const u8 = null,
    allow_insecure: ?bool = null,
    tfo: ?bool = null,
    raw_uri: ?[]const u8 = null,

    fn deinit(self: *NormalizedNode, allocator: std.mem.Allocator) void {
        allocator.free(self.scheme);
        allocator.free(self.name);
        allocator.free(self.server);
        if (self.xhttp_extra) |v| allocator.free(v);
        if (self.finalmask) |v| allocator.free(v);
        if (self.hy2_ports) |v| allocator.free(v);
        if (self.mieru_port_range) |v| allocator.free(v);
        if (self.mieru_transport) |v| allocator.free(v);
        if (self.mieru_mux) |v| allocator.free(v);
        if (self.mieru_handshake) |v| allocator.free(v);
        if (self.mieru_tp) |v| allocator.free(v);
        if (self.wg_secret_key) |v| allocator.free(v);
        if (self.wg_public_key) |v| allocator.free(v);
        if (self.wg_preshared_key) |v| allocator.free(v);
        if (self.wg_address) |v| allocator.free(v);
        if (self.wg_reserved) |v| allocator.free(v);
        if (self.wg_allowed_ips) |v| allocator.free(v);
        if (self.wg_remote_dns) |v| allocator.free(v);
        if (self.group) |v| allocator.free(v);
        if (self.source_tag) |v| allocator.free(v);
        if (self.protocol) |v| allocator.free(v);
        if (self.method) |v| allocator.free(v);
        if (self.username) |v| allocator.free(v);
        if (self.password) |v| allocator.free(v);
        if (self.uuid) |v| allocator.free(v);
        if (self.network) |v| allocator.free(v);
        if (self.transport_mode) |v| allocator.free(v);
        if (self.security) |v| allocator.free(v);
        if (self.host) |v| allocator.free(v);
        if (self.path) |v| allocator.free(v);
        if (self.sni) |v| allocator.free(v);
        if (self.flow) |v| allocator.free(v);
        if (self.obfs) |v| allocator.free(v);
        if (self.obfs_host) |v| allocator.free(v);
        if (self.obfs_password) |v| allocator.free(v);
        if (self.protocol_param) |v| allocator.free(v);
        if (self.alpn) |v| allocator.free(v);
        if (self.congestion_control) |v| allocator.free(v);
        if (self.udp_relay_mode) |v| allocator.free(v);
        if (self.fingerprint) |v| allocator.free(v);
        if (self.public_key) |v| allocator.free(v);
        if (self.short_id) |v| allocator.free(v);
        if (self.spider_x) |v| allocator.free(v);
        if (self.raw_uri) |v| allocator.free(v);
    }
};

const ClashKvEntry = struct {
    key: []u8,
    value: []u8,

    fn deinit(self: *ClashKvEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

const ClashXhttpReuse = struct {
    max_concurrency: ?[]u8 = null,
    max_connections: ?[]u8 = null,
    c_max_reuse_times: ?[]u8 = null,
    h_max_request_times: ?[]u8 = null,
    h_max_reusable_secs: ?[]u8 = null,
    h_keep_alive_period: ?[]u8 = null,

    fn hasAny(self: ClashXhttpReuse) bool {
        return self.max_concurrency != null or
            self.max_connections != null or
            self.c_max_reuse_times != null or
            self.h_max_request_times != null or
            self.h_max_reusable_secs != null or
            self.h_keep_alive_period != null;
    }

    fn deinit(self: *ClashXhttpReuse, allocator: std.mem.Allocator) void {
        if (self.max_concurrency) |v| allocator.free(v);
        if (self.max_connections) |v| allocator.free(v);
        if (self.c_max_reuse_times) |v| allocator.free(v);
        if (self.h_max_request_times) |v| allocator.free(v);
        if (self.h_max_reusable_secs) |v| allocator.free(v);
        if (self.h_keep_alive_period) |v| allocator.free(v);
    }
};

const ClashXhttpDownload = struct {
    present: bool = false,
    server: ?[]u8 = null,
    port_text: ?[]u8 = null,
    path: ?[]u8 = null,
    host: ?[]u8 = null,
    tls: ?bool = null,
    sni: ?[]u8 = null,
    fingerprint: ?[]u8 = null,
    cert_fingerprint: ?[]u8 = null,
    alpn: ?[]u8 = null,
    skip_cert_verify: ?bool = null,
    reality_opts_present: bool = false,
    reality_public_key: ?[]u8 = null,
    reality_short_id: ?[]u8 = null,
    reality_spider_x: ?[]u8 = null,
    no_grpc_header: ?bool = null,
    x_padding_bytes: ?[]u8 = null,
    headers: std.ArrayList(ClashKvEntry) = .{},
    reuse: ClashXhttpReuse = .{},

    fn deinit(self: *ClashXhttpDownload, allocator: std.mem.Allocator) void {
        if (self.server) |v| allocator.free(v);
        if (self.port_text) |v| allocator.free(v);
        if (self.path) |v| allocator.free(v);
        if (self.host) |v| allocator.free(v);
        if (self.sni) |v| allocator.free(v);
        if (self.fingerprint) |v| allocator.free(v);
        if (self.cert_fingerprint) |v| allocator.free(v);
        if (self.alpn) |v| allocator.free(v);
        if (self.reality_public_key) |v| allocator.free(v);
        if (self.reality_short_id) |v| allocator.free(v);
        if (self.reality_spider_x) |v| allocator.free(v);
        if (self.x_padding_bytes) |v| allocator.free(v);
        for (self.headers.items) |*entry| entry.deinit(allocator);
        self.headers.deinit(allocator);
        self.reuse.deinit(allocator);
    }
};

const ClashProxy = struct {
    anytls_options: AnyTlsOptions = .{},
    invalid_anytls_option: bool = false,
    name: ?[]u8 = null,
    proxy_type: ?[]u8 = null,
    server: ?[]u8 = null,
    port_text: ?[]u8 = null,
    ports: ?[]u8 = null,
    port_range: ?[]u8 = null,
    hop_interval: ?[]u8 = null,
    transport: ?[]u8 = null,
    multiplexing: ?[]u8 = null,
    handshake_mode: ?[]u8 = null,
    mtu: ?[]u8 = null,
    traffic_pattern: ?[]u8 = null,
    cipher: ?[]u8 = null,
    username: ?[]u8 = null,
    password: ?[]u8 = null,
    uuid: ?[]u8 = null,
    alter_id: ?[]u8 = null,
    flow: ?[]u8 = null,
    encryption: ?[]u8 = null,
    tls: ?bool = null,
    ip: ?[]u8 = null,
    protocol: ?[]u8 = null,
    protocol_param: ?[]u8 = null,
    obfs: ?[]u8 = null,
    obfs_param: ?[]u8 = null,
    obfs_password: ?[]u8 = null,
    plugin: ?[]u8 = null,
    plugin_mode: ?[]u8 = null,
    plugin_host: ?[]u8 = null,
    network: ?[]u8 = null,
    sni: ?[]u8 = null,
    ws_path: ?[]u8 = null,
    ws_host: ?[]u8 = null,
    grpc_service_name: ?[]u8 = null,
    h2_path: ?[]u8 = null,
    h2_host: ?[]u8 = null,
    http_path: ?[]u8 = null,
    http_host: ?[]u8 = null,
    xhttp_path: ?[]u8 = null,
    xhttp_host: ?[]u8 = null,
    xhttp_mode: ?[]u8 = null,
    xhttp_no_grpc_header: ?bool = null,
    xhttp_x_padding_bytes: ?[]u8 = null,
    xhttp_sc_max_each_post_bytes: ?[]u8 = null,
    xhttp_sc_min_posts_interval_ms: ?[]u8 = null,
    xhttp_headers: std.ArrayList(ClashKvEntry) = .{},
    xhttp_reuse: ClashXhttpReuse = .{},
    xhttp_download: ClashXhttpDownload = .{},
    reality_public_key: ?[]u8 = null,
    reality_short_id: ?[]u8 = null,
    fingerprint: ?[]u8 = null,
    cert_fingerprint: ?[]u8 = null,
    alpn: ?[]u8 = null,
    congestion_control: ?[]u8 = null,
    udp_relay_mode: ?[]u8 = null,
    disable_sni: ?bool = null,
    zero_rtt_handshake: ?bool = null,
    skip_cert_verify: ?bool = null,
    tfo: ?bool = null,
    ss_opts_enabled: ?bool = null,
    wg_private_key: ?[]u8 = null,
    wg_public_key: ?[]u8 = null,
    wg_preshared_key: ?[]u8 = null,
    wg_ipv6: ?[]u8 = null,
    wg_reserved: ?[]u8 = null,
    wg_dns: ?[]u8 = null,
    wg_allowed_ips: ?[]u8 = null,
    wg_keepalive: ?[]u8 = null,
    wg_peer_count: usize = 0,
    wg_peer_server: ?[]u8 = null,
    wg_peer_port: ?[]u8 = null,
    wg_peer_public_key: ?[]u8 = null,
    wg_peer_preshared_key: ?[]u8 = null,
    wg_peer_reserved: ?[]u8 = null,
    wg_peer_allowed_ips: ?[]u8 = null,

    fn deinit(self: *ClashProxy, allocator: std.mem.Allocator) void {
        if (self.name) |v| allocator.free(v);
        if (self.proxy_type) |v| allocator.free(v);
        if (self.server) |v| allocator.free(v);
        if (self.port_text) |v| allocator.free(v);
        if (self.ports) |v| allocator.free(v);
        if (self.port_range) |v| allocator.free(v);
        if (self.hop_interval) |v| allocator.free(v);
        if (self.transport) |v| allocator.free(v);
        if (self.multiplexing) |v| allocator.free(v);
        if (self.handshake_mode) |v| allocator.free(v);
        if (self.mtu) |v| allocator.free(v);
        if (self.traffic_pattern) |v| allocator.free(v);
        if (self.cipher) |v| allocator.free(v);
        if (self.username) |v| allocator.free(v);
        if (self.password) |v| allocator.free(v);
        if (self.uuid) |v| allocator.free(v);
        if (self.alter_id) |v| allocator.free(v);
        if (self.flow) |v| allocator.free(v);
        if (self.encryption) |v| allocator.free(v);
        if (self.ip) |v| allocator.free(v);
        if (self.protocol) |v| allocator.free(v);
        if (self.protocol_param) |v| allocator.free(v);
        if (self.obfs) |v| allocator.free(v);
        if (self.obfs_param) |v| allocator.free(v);
        if (self.obfs_password) |v| allocator.free(v);
        if (self.plugin) |v| allocator.free(v);
        if (self.plugin_mode) |v| allocator.free(v);
        if (self.plugin_host) |v| allocator.free(v);
        if (self.network) |v| allocator.free(v);
        if (self.sni) |v| allocator.free(v);
        if (self.ws_path) |v| allocator.free(v);
        if (self.ws_host) |v| allocator.free(v);
        if (self.grpc_service_name) |v| allocator.free(v);
        if (self.h2_path) |v| allocator.free(v);
        if (self.h2_host) |v| allocator.free(v);
        if (self.http_path) |v| allocator.free(v);
        if (self.http_host) |v| allocator.free(v);
        if (self.xhttp_path) |v| allocator.free(v);
        if (self.xhttp_host) |v| allocator.free(v);
        if (self.xhttp_mode) |v| allocator.free(v);
        if (self.xhttp_x_padding_bytes) |v| allocator.free(v);
        if (self.xhttp_sc_max_each_post_bytes) |v| allocator.free(v);
        if (self.xhttp_sc_min_posts_interval_ms) |v| allocator.free(v);
        for (self.xhttp_headers.items) |*entry| entry.deinit(allocator);
        self.xhttp_headers.deinit(allocator);
        self.xhttp_reuse.deinit(allocator);
        self.xhttp_download.deinit(allocator);
        if (self.reality_public_key) |v| allocator.free(v);
        if (self.reality_short_id) |v| allocator.free(v);
        if (self.fingerprint) |v| allocator.free(v);
        if (self.cert_fingerprint) |v| allocator.free(v);
        if (self.alpn) |v| allocator.free(v);
        if (self.congestion_control) |v| allocator.free(v);
        if (self.udp_relay_mode) |v| allocator.free(v);
        if (self.wg_private_key) |v| allocator.free(v);
        if (self.wg_public_key) |v| allocator.free(v);
        if (self.wg_preshared_key) |v| allocator.free(v);
        if (self.wg_ipv6) |v| allocator.free(v);
        if (self.wg_reserved) |v| allocator.free(v);
        if (self.wg_dns) |v| allocator.free(v);
        if (self.wg_allowed_ips) |v| allocator.free(v);
        if (self.wg_keepalive) |v| allocator.free(v);
        if (self.wg_peer_server) |v| allocator.free(v);
        if (self.wg_peer_port) |v| allocator.free(v);
        if (self.wg_peer_public_key) |v| allocator.free(v);
        if (self.wg_peer_preshared_key) |v| allocator.free(v);
        if (self.wg_peer_reserved) |v| allocator.free(v);
        if (self.wg_peer_allowed_ips) |v| allocator.free(v);
    }
};

const ContentInfo = struct {
    kind: InputKind,
    content: []const u8,
};

// Store only field names and line numbers: a storage URI may contain credentials.
const XdriveField = enum { UUID, @"地址/端口", encryption, xdriveSettings, mux };
const XdriveSkip = struct {
    line: usize,
    missing: std.EnumSet(XdriveField),

    fn write(self: XdriveSkip, writer: anytype) !void {
        try writer.print("XDRIVE 第 {d} 行已跳过。", .{self.line});
        if (self.missing.count() == 0) {
            try writer.writeAll("当前无法无损导入此 URI 扩展。");
        } else {
            try writer.writeAll("链接缺少");
            var fields = self.missing.iterator();
            while (fields.next()) |field| try writer.print(" {s}", .{@tagName(field)});
            try writer.writeAll("。");
        }
        try writer.writeAll("请使用完整客户端出站 JSON 或 XDRIVE 表单。\n");
    }
};

fn queryTokenIs(encoded: []const u8, comptime token: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(encoded, token)) return true;
    var buf: [token.len * 3]u8 = undefined;
    if (encoded.len > buf.len or std.mem.indexOfScalar(u8, encoded, '%') == null) return false;
    return std.ascii.eqlIgnoreCase(std.Uri.percentDecodeBackwards(&buf, encoded), token);
}

fn xdriveSkip(line: []const u8, line_number: usize) ?XdriveSkip {
    const prefix = "vless://";
    if (!std.ascii.startsWithIgnoreCase(line, prefix)) return null;
    const uri = splitQuery(splitFragment(line[prefix.len..]).before);
    var missing = std.EnumSet(XdriveField).initFull();
    var is_xdrive = false;
    var params = std.mem.tokenizeScalar(u8, uri.query, '&');
    while (params.next()) |param| {
        const eq = std.mem.indexOfScalar(u8, param, '=') orelse continue;
        const key = param[0..eq];
        const value = param[eq + 1 ..];
        if (value.len == 0) continue;
        if (queryTokenIs(key, "type") and queryTokenIs(value, "xdrive")) is_xdrive = true;
        if (queryTokenIs(key, "encryption") and !queryTokenIs(value, "none")) missing.remove(.encryption);
        if (queryTokenIs(key, "xdriveSettings")) missing.remove(.xdriveSettings);
        if (queryTokenIs(key, "mux")) missing.remove(.mux);
    }
    if (!is_xdrive) return null;

    var endpoint = uri.before;
    if (std.mem.indexOfScalar(u8, endpoint, '@')) |at| {
        if (at != 0) missing.remove(.UUID);
        endpoint = endpoint[at + 1 ..];
    }
    if (splitHostPortText(endpoint)) |hp| {
        if (hp.host.len != 0 and std.mem.indexOfAny(u8, hp.host, "[]@") == null and
            hp.port_text.len != 0 and std.mem.indexOfNone(u8, hp.port_text, "0123456789") == null and
            (parsePort(hp.port_text) catch 0) != 0) missing.remove(.@"地址/端口");
    } else |_| {}
    return .{ .line = line_number, .missing = missing };
}

const InvalidLineNotice = struct {
    line: usize,
    scheme: [24]u8 = undefined,
    scheme_len: usize = 0,
    reason: []const u8,

    fn schemeSlice(self: *const InvalidLineNotice) []const u8 {
        return self.scheme[0..self.scheme_len];
    }
};

const ParseResult = struct {
    nodes: std.ArrayList(NormalizedNode),
    xdrive_skips: std.ArrayList(XdriveSkip) = .empty,
    invalid_notices: std.ArrayList(InvalidLineNotice) = .empty,
    total_lines: usize = 0,
    uri_lines: usize = 0,
    valid_lines: usize = 0,
    invalid_lines: usize = 0,
    ignored_lines: usize = 0,
    kind: InputKind = .unknown,

    fn init(_: std.mem.Allocator) ParseResult {
        return .{
            .nodes = std.ArrayList(NormalizedNode){},
        };
    }

    fn addOwnedNode(self: *ParseResult, allocator: std.mem.Allocator, node: NormalizedNode) !void {
        var owned = node;
        errdefer owned.deinit(allocator);
        try self.nodes.append(allocator, owned);
        self.valid_lines += 1;
    }

    fn recordInvalidNotice(self: *ParseResult, allocator: std.mem.Allocator, line_number: usize, line: []const u8, err: anyerror) void {
        if (self.invalid_notices.items.len >= 5) return;
        var notice = InvalidLineNotice{
            .line = line_number,
            .reason = diagnoseInvalidUriReason(allocator, line, err),
        };
        if (detectScheme(line)) |raw_scheme| {
            const n = @min(raw_scheme.len, notice.scheme.len);
            for (raw_scheme[0..n], 0..) |ch, idx| {
                notice.scheme[idx] = std.ascii.toLower(ch);
            }
            notice.scheme_len = n;
        }
        self.invalid_notices.append(allocator, notice) catch {};
    }

    fn writeXdriveSkips(self: *const ParseResult, writer: anytype) !void {
        for (self.xdrive_skips.items) |notice| try notice.write(writer);
    }

    fn deinit(self: *ParseResult, allocator: std.mem.Allocator) void {
        for (self.nodes.items) |*node| node.deinit(allocator);
        self.nodes.deinit(allocator);
        self.xdrive_skips.deinit(allocator);
        self.invalid_notices.deinit(allocator);
    }
};

fn trimLineNoise(input: []const u8) []const u8 {
    var s = input;
    while (true) {
        const before = s.len;
        s = std.mem.trim(u8, s, " \t\r\n");
        const prefixes = [_][]const u8{ "\xef\xbb\xbf", "\xc2\xa0", "\xe2\x80\x8b", "\xe2\x80\x8c", "\xe2\x80\x8d", "\xe2\x81\xa0", "\xe3\x80\x80" };
        for (prefixes) |p| {
            while (std.mem.startsWith(u8, s, p)) s = s[p.len..];
            while (std.mem.endsWith(u8, s, p)) s = s[0 .. s.len - p.len];
        }
        if (s.len == before) break;
    }
    return s;
}

fn diagnoseInvalidUriReason(allocator: std.mem.Allocator, line: []const u8, err: anyerror) []const u8 {
    switch (err) {
        error.InvalidCharacter, error.Overflow => return "端口号无效（应为 1-65535 的数字，请检查是否夹杂多余字符）",
        error.InvalidBase64, error.InvalidPadding => return "Base64 内容解码失败（链接可能不完整或被截断）",
        error.InvalidPercentEncoding => return "URL 百分号编码格式无效",
        else => {},
    }
    const err_name = @errorName(err);
    if (std.mem.indexOf(u8, err_name, "Syntax") != null or std.mem.indexOf(u8, err_name, "Unexpected") != null) {
        return "内嵌 JSON 格式无效（链接可能被截断）";
    }
    const scheme = detectScheme(line) orelse return "未识别到有效的协议前缀（如 vless://）";
    const body = line[scheme.len + 3 ..];
    if (std.ascii.eqlIgnoreCase(scheme, "vless") or std.ascii.eqlIgnoreCase(scheme, "trojan")) {
        const parts = splitFragment(body);
        const qm = splitQuery(parts.before);
        const at = std.mem.lastIndexOfScalar(u8, qm.before, '@') orelse return "缺少 @ 分隔符（无法识别账号与服务器地址）";
        var hp = trimLineNoise(qm.before[at + 1 ..]);
        if (std.mem.indexOfScalar(u8, hp, '/')) |slash| hp = hp[0..slash];
        if (hp.len == 0) return "服务器地址为空";
        if (splitHostPortText(hp)) |sp| {
            if (sp.host.len == 0) return "服务器地址为空";
            if (sp.port_text.len > 0) {
                _ = parsePort(sp.port_text) catch return "端口号无效（应为 1-65535 的数字）";
            }
        } else |_| {
            return "服务器地址或端口格式无效";
        }
        if (std.ascii.eqlIgnoreCase(scheme, "vless") and qm.query.len > 0) {
            if (std.mem.replaceOwned(u8, allocator, qm.query, "+", " ")) |q| {
                defer allocator.free(q);
                if (xrayQueryObject(allocator, q, "extra")) |v| {
                    if (v) |buf| allocator.free(buf);
                } else |_| {
                    return "XHTTP extra 参数不是有效的 JSON 对象";
                }
                if (xrayQueryObject(allocator, q, "fm")) |v| {
                    if (v) |buf| allocator.free(buf);
                } else |_| {
                    return "FinalMask fm 参数不是有效的 JSON 对象";
                }
            } else |_| {}
        }
    } else if (std.ascii.eqlIgnoreCase(scheme, "vmess")) {
        return "VMess 节点内容无效（请检查 Base64/JSON 是否完整且包含地址和端口）";
    } else if (std.ascii.eqlIgnoreCase(scheme, "tuic")) {
        return "TUIC 链接缺少账号/密码或拥塞控制/UDP 中继参数无效";
    } else if (std.ascii.eqlIgnoreCase(scheme, "hysteria2") or std.ascii.eqlIgnoreCase(scheme, "hy2")) {
        return "Hysteria2 链接缺少密码或端口跳跃/mport 参数无效";
    } else if (std.ascii.eqlIgnoreCase(scheme, "mieru") or std.ascii.eqlIgnoreCase(scheme, "mierus")) {
        return "Mieru 链接缺少用户名/密码/端口或传输协议参数无效";
    } else if (std.ascii.eqlIgnoreCase(scheme, "wireguard") or std.ascii.eqlIgnoreCase(scheme, "wg")) {
        return "WireGuard 链接缺少私钥/公钥/服务器地址或 reserved/MTU 参数无效";
    }
    return "链接格式或必填参数无效";
}

pub fn main() void {
    run() catch |err| {
        const stderr = std.fs.File.stderr().deprecatedWriter();
        switch (err) {
            error.HelpRequested => {
                printUsage(std.fs.File.stdout().deprecatedWriter()) catch {};
                std.process.exit(0);
            },
            error.InvalidArguments => {
                printUsage(stderr) catch {};
            },
            error.UnsupportedInputKind => {
                stderr.print("error: unsupported input kind for this command\n", .{}) catch {};
            },
            else => {
                stderr.print("error: {s}\n", .{@errorName(err)}) catch {};
            },
        }
        std.process.exit(1);
    };
}

fn run() !void {
    const allocator = std.heap.c_allocator;
    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    const options = try parseArgs(args);
    switch (options.command) {
        .version => {
            try std.fs.File.stdout().writeAll(app_version);
            try std.fs.File.stdout().writeAll("\n");
        },
        .inspect => try runInspect(allocator, options),
        .parse_uri_lines => try runParseUriLines(allocator, options),
        .compare_fancyss => try runCompareFancyss(allocator, options),
        .summary => try runSummary(allocator, options),
        .extract_dns => try runExtractDns(allocator, options),
        .filter_xray_retired => try runFilterXrayRetired(allocator, options),
        .filter_nodes => try runFilterNodes(allocator, options),
        .hash_nodes => try runHashNodes(allocator, options),
        .compare_files => try runCompareFiles(allocator, options),
        .normalize_manual => try runNormalizeManual(allocator, options),
        .jsonl_meta => try runJsonlMeta(allocator, options),
        .parse_xdrive => try runParseXdrive(allocator, options),
    }
}

fn printUsage(writer: anytype) !void {
    try writer.writeAll(
        "Usage:\n" ++
        "  sub-tool inspect [--input path]\n" ++
        "  sub-tool parse-uri-lines [--input path] [--output path] [--format normalized|fancyss] [--group name] [--source-tag tag] [--profile-id value] [--source-url-hash hash] [--airport-identity value] [--source-scope value] [--reuse-ids-from path] [--compare-with path] [--diff-output path] [--diff-summary-output path] [--diff-format tsv|log] [--summary-output path] [--shell-summary-output path] [--node-log-output path] [--exclude-pattern pattern] [--include-pattern pattern] [--keep-info-node 0|1] [--mode value] [--pkg-type full|lite] [--sub-ai 0|1] [--force-secure 0|1] [--hy2-up value] [--hy2-dl value] [--hy2-tfo-switch value] [--hy2-cg-opt value] [--log-level none|summary|verbose] [--log-output path] [--include-raw]\n" ++
        "  sub-tool compare-fancyss --old path --new path [--output path] [--diff-summary-output path] [--diff-format tsv|log]\n" ++
        "  sub-tool summary [--input path]\n" ++
        "  sub-tool extract-dns [--input path] [--key nameserver|proxy-server-nameserver] [--private-only 0|1] [--output path]\n" ++
        "  sub-tool filter-xray-retired [--input path] [--output path] [--skip-output path] [--warn-output path]\n" ++
        "  sub-tool filter-nodes [--input path] [--output path] [--exclude-pattern pattern] [--include-pattern pattern] [--keep-info-node 0|1]\n" ++
        "  sub-tool hash-nodes [--input path] [--mode canonical|sorted|identity]\n" ++
        "  sub-tool compare-files --old path --new path\n" ++
        "  sub-tool normalize-manual [--input path] [--output path]\n" ++
        "  sub-tool jsonl-meta --input path --action groups|first-meta|rewrite-group|strip-cache [--group-hash value] [--output path]\n" ++
        "  sub-tool parse-xdrive --input path --output path [--group value] [--mode value] [--exclude-pattern pattern] [--include-pattern pattern] [--keep-info-node 0|1]\n" ++
        "  sub-tool version\n",
    );
}

fn parseArgs(args: []const []const u8) !Options {
    if (args.len < 2) return error.InvalidArguments;

    const command = blk: {
        if (std.mem.eql(u8, args[1], "inspect")) break :blk Command.inspect;
        if (std.mem.eql(u8, args[1], "parse-uri-lines")) break :blk Command.parse_uri_lines;
        if (std.mem.eql(u8, args[1], "compare-fancyss")) break :blk Command.compare_fancyss;
        if (std.mem.eql(u8, args[1], "summary")) break :blk Command.summary;
        if (std.mem.eql(u8, args[1], "extract-dns")) break :blk Command.extract_dns;
        if (std.mem.eql(u8, args[1], "filter-xray-retired")) break :blk Command.filter_xray_retired;
        if (std.mem.eql(u8, args[1], "filter-nodes")) break :blk Command.filter_nodes;
        if (std.mem.eql(u8, args[1], "hash-nodes")) break :blk Command.hash_nodes;
        if (std.mem.eql(u8, args[1], "compare-files")) break :blk Command.compare_files;
        if (std.mem.eql(u8, args[1], "normalize-manual")) break :blk Command.normalize_manual;
        if (std.mem.eql(u8, args[1], "jsonl-meta")) break :blk Command.jsonl_meta;
        if (std.mem.eql(u8, args[1], "parse-xdrive")) break :blk Command.parse_xdrive;
        if (std.mem.eql(u8, args[1], "version")) break :blk Command.version;
        if (std.mem.eql(u8, args[1], "-h") or std.mem.eql(u8, args[1], "--help")) return error.HelpRequested;
        return error.InvalidArguments;
    };

    var options = Options{ .command = command };
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--input")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.input = args[i];
        } else if (std.mem.eql(u8, arg, "--old")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.old_input = args[i];
        } else if (std.mem.eql(u8, arg, "--new")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.new_input = args[i];
        } else if (std.mem.eql(u8, arg, "--output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.output = args[i];
        } else if (std.mem.eql(u8, arg, "--compare-with")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.compare_with = args[i];
        } else if (std.mem.eql(u8, arg, "--diff-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.diff_output = args[i];
        } else if (std.mem.eql(u8, arg, "--diff-summary-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.diff_summary_output = args[i];
        } else if (std.mem.eql(u8, arg, "--diff-format")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            if (std.mem.eql(u8, args[i], "tsv")) {
                options.diff_format = .tsv;
            } else if (std.mem.eql(u8, args[i], "log")) {
                options.diff_format = .log;
            } else {
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--summary-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.summary_output = args[i];
        } else if (std.mem.eql(u8, arg, "--shell-summary-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.shell_summary_output = args[i];
        } else if (std.mem.eql(u8, arg, "--node-log-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.node_log_output = args[i];
        } else if (std.mem.eql(u8, arg, "--action")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.meta_action = args[i];
        } else if (std.mem.eql(u8, arg, "--group-hash")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.group_hash = args[i];
        } else if (std.mem.eql(u8, arg, "--exclude-pattern")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.exclude_pattern = args[i];
        } else if (std.mem.eql(u8, arg, "--include-pattern")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.include_pattern = args[i];
        } else if (std.mem.eql(u8, arg, "--group")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.group = args[i];
        } else if (std.mem.eql(u8, arg, "--source-tag")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.source_tag = args[i];
        } else if (std.mem.eql(u8, arg, "--profile-id")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.profile_id = args[i];
        } else if (std.mem.eql(u8, arg, "--source-url-hash")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.source_url_hash = args[i];
        } else if (std.mem.eql(u8, arg, "--airport-identity")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.airport_identity = args[i];
        } else if (std.mem.eql(u8, arg, "--source-scope")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.source_scope = args[i];
        } else if (std.mem.eql(u8, arg, "--reuse-ids-from")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.reuse_ids_from = args[i];
        } else if (std.mem.eql(u8, arg, "--keep-info-node")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.keep_info_node = parseBoolArg(args[i]);
        } else if (std.mem.eql(u8, arg, "--format")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            if (std.mem.eql(u8, args[i], "normalized")) {
                options.format = .normalized;
            } else if (std.mem.eql(u8, args[i], "fancyss")) {
                options.format = .fancyss;
            } else {
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--mode")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.mode = args[i];
        } else if (std.mem.eql(u8, arg, "--pkg-type")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.pkg_type = args[i];
        } else if (std.mem.eql(u8, arg, "--sub-ai")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.sub_ai_force = parseBoolArg(args[i]);
        } else if (std.mem.eql(u8, arg, "--force-secure")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.force_secure = parseBoolArg(args[i]);
        } else if (std.mem.eql(u8, arg, "--hy2-up")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.hy2_up = args[i];
        } else if (std.mem.eql(u8, arg, "--hy2-dl")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.hy2_dl = args[i];
        } else if (std.mem.eql(u8, arg, "--hy2-tfo-switch")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.hy2_tfo_switch = args[i];
        } else if (std.mem.eql(u8, arg, "--hy2-cg-opt")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.hy2_cg_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--log-level")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            if (std.mem.eql(u8, args[i], "none")) {
                options.log_level = .none;
            } else if (std.mem.eql(u8, args[i], "summary")) {
                options.log_level = .summary;
            } else if (std.mem.eql(u8, args[i], "verbose")) {
                options.log_level = .verbose;
            } else {
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--log-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.log_output = args[i];
        } else if (std.mem.eql(u8, arg, "--key")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.dns_key = args[i];
        } else if (std.mem.eql(u8, arg, "--private-only")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.private_only = parseBoolArg(args[i]);
        } else if (std.mem.eql(u8, arg, "--skip-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.skip_output = args[i];
        } else if (std.mem.eql(u8, arg, "--warn-output")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            options.warn_output = args[i];
        } else if (std.mem.eql(u8, arg, "--include-raw")) {
            options.include_raw = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            return error.HelpRequested;
        } else {
            return error.InvalidArguments;
        }
    }

    return options;
}

fn runInspect(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    const info = try detectContentInfo(allocator, raw);
    defer if (info.content.ptr != raw.ptr) allocator.free(info.content);
    const redirect_url = if (info.kind == .html_redirect)
        try extractHtmlRedirectTargetAlloc(allocator, info.content)
    else
        null;
    defer if (redirect_url) |value| allocator.free(value);

    var scheme_counts = std.StringHashMap(usize).init(allocator);
    defer scheme_counts.deinit();
    const line_count = countUriSchemes(&scheme_counts, info.content);

    const stdout = std.fs.File.stdout().deprecatedWriter();
    try stdout.print(
        "{{\"kind\":\"{s}\",\"line_count\":{d},\"payload_bytes\":{d},\"scheme_count\":{d},\"schemes\":{{",
        .{ info.kind.name(), line_count.total_lines, info.content.len, line_count.scheme_total },
    );

    var it = scheme_counts.iterator();
    var first = true;
    while (it.next()) |entry| {
        if (!first) try stdout.writeAll(",");
        first = false;
        try writeJsonString(stdout, entry.key_ptr.*);
        try stdout.writeAll(":");
        try stdout.print("{d}", .{entry.value_ptr.*});
    }
    try stdout.writeAll("}");
    if (redirect_url) |value| {
        try stdout.writeAll(",\"redirect_url\":");
        try writeJsonString(stdout, value);
    }
    if (info.kind == .json or info.kind == .json_error) {
        const has_ob = detectJsonHasOutbound(allocator, info.content);
        try stdout.print(",\"has_outbound\":{s}", .{if (has_ob) "true" else "false"});
    }
    try stdout.writeAll("}\n");
}

fn runParseUriLines(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var result = try parseSubscription(allocator, raw, options);
    defer result.deinit(allocator);

    try result.writeXdriveSkips(std.fs.File.stderr().deprecatedWriter());
    if (result.xdrive_skips.items.len != 0 and result.nodes.items.len == 0) {
        try writeParseLogFile(options, &result);
        return error.NoImportableNodes;
    }

    const writer_file = if (options.output) |path|
        try std.fs.cwd().createFile(path, .{ .truncate = true })
    else
        null;
    defer if (writer_file) |*file| file.close();

    const writer = if (writer_file) |file|
        file.deprecatedWriter()
    else
        std.fs.File.stdout().deprecatedWriter();

    switch (options.format) {
        .normalized => {
            for (result.nodes.items) |node| {
                try writer.print("{f}\n", .{std.json.fmt(node, .{ .emit_null_optional_fields = false })});
            }
        },
        .fancyss => {
            var rendered_nodes = std.ArrayList(CompareNode){};
            defer {
                for (rendered_nodes.items) |*node| node.deinit(allocator);
                rendered_nodes.deinit(allocator);
            }
            var exclude_filter = try KeywordFilter.init(allocator, options.exclude_pattern);
            defer exclude_filter.deinit(allocator);
            var include_filter = try KeywordFilter.init(allocator, options.include_pattern);
            defer include_filter.deinit(allocator);

            for (result.nodes.items) |node| {
                const json = try buildFancyssNodeJsonAlloc(allocator, node, options);
                if (json == null) continue;
                defer allocator.free(json.?);
                const parsed_node = try parseCompareNodeAlloc(allocator, json.?, true);
                if (!(try shouldKeepRenderedNode(allocator, parsed_node, &exclude_filter, &include_filter, options.keep_info_node))) {
                    var filtered = parsed_node;
                    filtered.deinit(allocator);
                    continue;
                }
                try rendered_nodes.append(allocator, parsed_node);
            }

            if (options.reuse_ids_from) |reuse_path| {
                const old_nodes = try loadCompareNodesAlloc(allocator, reuse_path, false);
                defer {
                    for (old_nodes) |*node| node.deinit(allocator);
                    allocator.free(old_nodes);
                }

                const old_used = try allocator.alloc(bool, old_nodes.len);
                defer allocator.free(old_used);
                @memset(old_used, false);

                const new_used = try allocator.alloc(bool, rendered_nodes.items.len);
                defer allocator.free(new_used);
                @memset(new_used, false);

                const reused_old_index = try allocator.alloc(?usize, rendered_nodes.items.len);
                defer allocator.free(reused_old_index);
                for (reused_old_index) |*slot| slot.* = null;

                for (old_nodes, 0..) |old_node, old_idx| {
                    const new_idx = findUnmatchedIdentity(rendered_nodes.items, new_used, .identity, old_node) orelse continue;
                    old_used[old_idx] = true;
                    new_used[new_idx] = true;
                    reused_old_index[new_idx] = old_idx;
                }

                for (old_nodes, 0..) |old_node, old_idx| {
                    if (old_used[old_idx]) continue;
                    if (countUnmatchedIdentity(rendered_nodes.items, new_used, .primary, old_node) != 1) continue;
                    const new_idx = findUnmatchedIdentity(rendered_nodes.items, new_used, .primary, old_node) orelse continue;
                    old_used[old_idx] = true;
                    new_used[new_idx] = true;
                    reused_old_index[new_idx] = old_idx;
                }

                for (old_nodes, 0..) |old_node, old_idx| {
                    if (old_used[old_idx]) continue;
                    if (countUnmatchedIdentity(rendered_nodes.items, new_used, .profile_name, old_node) != 1) continue;
                    const new_idx = findUnmatchedIdentity(rendered_nodes.items, new_used, .profile_name, old_node) orelse continue;
                    old_used[old_idx] = true;
                    new_used[new_idx] = true;
                    reused_old_index[new_idx] = old_idx;
                }

                for (old_nodes, 0..) |old_node, old_idx| {
                    if (old_used[old_idx]) continue;
                    if (countUnmatchedIdentity(rendered_nodes.items, new_used, .profile_secondary, old_node) != 1) continue;
                    const new_idx = findUnmatchedIdentity(rendered_nodes.items, new_used, .profile_secondary, old_node) orelse continue;
                    old_used[old_idx] = true;
                    new_used[new_idx] = true;
                    reused_old_index[new_idx] = old_idx;
                }

                for (old_nodes, 0..) |old_node, old_idx| {
                    if (old_used[old_idx]) continue;
                    if (countUnmatchedIdentity(rendered_nodes.items, new_used, .scope_secondary, old_node) != 1) continue;
                    const new_idx = findUnmatchedIdentity(rendered_nodes.items, new_used, .scope_secondary, old_node) orelse continue;
                    old_used[old_idx] = true;
                    new_used[new_idx] = true;
                    reused_old_index[new_idx] = old_idx;
                }

                for (rendered_nodes.items, 0..) |node, idx| {
                    if (reused_old_index[idx]) |old_idx| {
                        const old_node = old_nodes[old_idx];
                        if (old_node.id.len > 0) {
                            const reused_json = try appendReuseFieldsAlloc(allocator, node.raw_json, old_node.id, old_node.created_at);
                            defer allocator.free(reused_json);
                            try writer.writeAll(reused_json);
                            try writer.writeAll("\n");
                            continue;
                        }
                    }
                    try writer.writeAll(node.raw_json);
                    try writer.writeAll("\n");
                }
            } else {
                for (rendered_nodes.items) |node| {
                    try writer.writeAll(node.raw_json);
                    try writer.writeAll("\n");
                }
            }

            if (options.compare_with) |compare_path| {
                const diff_path = options.diff_output orelse return error.InvalidArguments;
                const old_nodes = try loadCompareNodesAlloc(allocator, compare_path, false);
                defer {
                    for (old_nodes) |*node| node.deinit(allocator);
                    allocator.free(old_nodes);
                }

                var diff_file = try std.fs.cwd().createFile(diff_path, .{ .truncate = true });
                defer diff_file.close();
                const summary = try writeCompareDiffWithFormat(diff_file.deprecatedWriter(), allocator, old_nodes, rendered_nodes.items, options.diff_format);
                if (options.diff_summary_output) |summary_path| {
                    var summary_file = try std.fs.cwd().createFile(summary_path, .{ .truncate = true });
                    defer summary_file.close();
                    try summary_file.deprecatedWriter().print(
                        "{{\"param\":{d},\"rename\":{d},\"new\":{d},\"deleted\":{d}}}\n",
                        .{ summary.param, summary.rename, summary.new, summary.deleted },
                    );
                }
            }

            if (options.summary_output) |summary_path| {
                try writeFancyssParseSummaryFile(allocator, summary_path, result, rendered_nodes.items);
            }
            if (options.shell_summary_output) |shell_summary_path| {
                try writeFancyssShellSummaryFile(allocator, shell_summary_path, raw, result, rendered_nodes.items, options.pkg_type orelse "full");
            }
            if (options.node_log_output) |node_log_path| {
                try writeFancyssNodeLogFile(node_log_path, rendered_nodes.items);
            }
        },
    }

    try writeParseLogFile(options, &result);
}

fn writeParseLogFile(options: Options, result: *const ParseResult) !void {
    const path = options.log_output orelse return;
    var log_file = try std.fs.cwd().createFile(path, .{ .truncate = true });
    defer log_file.close();
    const writer = log_file.deprecatedWriter();
    if (options.log_level != .none) try result.writeXdriveSkips(writer);
    try writeParseLogs(writer, result.nodes.items, options.log_level);
}

fn schemeSummaryKey(node: NormalizedNode) []const u8 {
    if (std.mem.eql(u8, node.scheme, "hy2") or std.mem.eql(u8, node.scheme, "hysteria2")) return "hysteria2";
    if (std.mem.eql(u8, node.scheme, "naive+https") or std.mem.eql(u8, node.scheme, "naive+quic")) return "naive";
    if (std.mem.eql(u8, node.scheme, "anytls")) return "anytls";
    if (std.mem.eql(u8, node.scheme, "socks") or std.mem.eql(u8, node.scheme, "socks5")) return "socks5";
    if (std.mem.eql(u8, node.scheme, "mieru") or std.mem.eql(u8, node.scheme, "mierus")) return "mieru";
    if (std.mem.eql(u8, node.scheme, "wireguard") or std.mem.eql(u8, node.scheme, "wg")) return "wireguard";
    return node.scheme;
}

fn renderSummaryKey(node: CompareNode) []const u8 {
    if (std.mem.eql(u8, node.type_id, "0")) return "ss";
    if (std.mem.eql(u8, node.type_id, "1")) return "ssr";
    if (std.mem.eql(u8, node.type_id, "3")) return "vmess";
    if (std.mem.eql(u8, node.type_id, "4")) {
        if (std.mem.eql(u8, node.xray_prot, "vmess")) return "vmess";
        if (std.mem.eql(u8, node.xray_prot, "vless")) return "vless";
        if (std.mem.eql(u8, node.xray_prot, "socks")) return "socks5";
        if (std.mem.eql(u8, node.xray_prot, "wireguard")) return "wireguard";
    }
    if (std.mem.eql(u8, node.type_id, "5")) return "trojan";
    if (std.mem.eql(u8, node.type_id, "6")) return "naive";
    if (std.mem.eql(u8, node.type_id, "7")) return "tuic";
    if (std.mem.eql(u8, node.type_id, "8")) return "hysteria2";
    if (std.mem.eql(u8, node.type_id, "9")) return "anytls";
    if (std.mem.eql(u8, node.type_id, "11")) return "mieru";
    return "other";
}

fn writeCountObject(writer: anytype, counts: *const std.StringHashMap(usize)) !void {
    try writer.writeAll("{");
    var first = true;
    var it = counts.iterator();
    while (it.next()) |entry| {
        if (!first) try writer.writeAll(",");
        first = false;
        try writeJsonString(writer, entry.key_ptr.*);
        try writer.writeAll(":");
        try writer.print("{d}", .{entry.value_ptr.*});
    }
    try writer.writeAll("}");
}

fn incrementCount(map: *std.StringHashMap(usize), key: []const u8) !void {
    const entry = try map.getOrPut(key);
    if (!entry.found_existing) entry.value_ptr.* = 0;
    entry.value_ptr.* += 1;
}

fn writeFancyssParseSummaryFile(allocator: std.mem.Allocator, path: []const u8, result: ParseResult, rendered_nodes: []const CompareNode) !void {
    var raw_counts = std.StringHashMap(usize).init(allocator);
    defer raw_counts.deinit();
    for (result.nodes.items) |node| {
        try incrementCount(&raw_counts, schemeSummaryKey(node));
    }

    var kept_counts = std.StringHashMap(usize).init(allocator);
    defer kept_counts.deinit();
    for (rendered_nodes) |node| {
        try incrementCount(&kept_counts, renderSummaryKey(node));
    }

    const filtered_nodes = if (result.nodes.items.len >= rendered_nodes.len)
        result.nodes.items.len - rendered_nodes.len
    else
        0;

    var file = try std.fs.cwd().createFile(path, .{ .truncate = true });
    defer file.close();
    const writer = file.deprecatedWriter();
    try writer.writeAll("{");
    try writeJsonString(writer, "kind");
    try writer.writeAll(":");
    try writeJsonString(writer, result.kind.name());
    try writer.writeAll(",");
    try writeJsonString(writer, "total_lines");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.total_lines});
    try writer.writeAll(",");
    try writeJsonString(writer, "uri_lines");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.uri_lines});
    try writer.writeAll(",");
    try writeJsonString(writer, "valid_lines");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.valid_lines});
    try writer.writeAll(",");
    try writeJsonString(writer, "invalid_lines");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.invalid_lines});
    try writer.writeAll(",");
    try writeJsonString(writer, "ignored_lines");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.ignored_lines});
    try writer.writeAll(",");
    try writeJsonString(writer, "raw_supported_nodes");
    try writer.writeAll(":");
    try writer.print("{d}", .{result.nodes.items.len});
    try writer.writeAll(",");
    try writeJsonString(writer, "kept_nodes");
    try writer.writeAll(":");
    try writer.print("{d}", .{rendered_nodes.len});
    try writer.writeAll(",");
    try writeJsonString(writer, "filtered_nodes");
    try writer.writeAll(":");
    try writer.print("{d}", .{filtered_nodes});
    try writer.writeAll(",");
    try writeJsonString(writer, "raw_counts");
    try writer.writeAll(":");
    try writeCountObject(writer, &raw_counts);
    try writer.writeAll(",");
    try writeJsonString(writer, "kept_counts");
    try writer.writeAll(":");
    try writeCountObject(writer, &kept_counts);
    try writer.writeAll("}\n");
}

fn runSummary(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var result = try parseSubscription(allocator, raw, options);
    defer result.deinit(allocator);

    try result.writeXdriveSkips(std.fs.File.stderr().deprecatedWriter());
    var scheme_counts = std.StringHashMap(usize).init(allocator);
    defer scheme_counts.deinit();

    var real_node_count: usize = 0;
    for (result.nodes.items) |node| {
        if (!isInfoNodeName(node.name)) real_node_count += 1;
        const entry = try scheme_counts.getOrPut(node.scheme);
        if (!entry.found_existing) entry.value_ptr.* = 0;
        entry.value_ptr.* += 1;
    }

    const stdout = std.fs.File.stdout().deprecatedWriter();
    try stdout.print(
        "{{\"kind\":\"{s}\",\"total_lines\":{d},\"valid_lines\":{d},\"invalid_lines\":{d},\"ignored_lines\":{d},\"node_count\":{d},\"real_node_count\":{d},\"schemes\":{{",
        .{
            result.kind.name(),
            result.total_lines,
            result.valid_lines,
            result.invalid_lines,
            result.ignored_lines,
            result.nodes.items.len,
            real_node_count,
        },
    );

    var it = scheme_counts.iterator();
    var first = true;
    while (it.next()) |entry| {
        if (!first) try stdout.writeAll(",");
        first = false;
        try writeJsonString(stdout, entry.key_ptr.*);
        try stdout.writeAll(":");
        try stdout.print("{d}", .{entry.value_ptr.*});
    }
    try stdout.writeAll("}}\n");
}

const CompareNode = struct {
    raw_json: []u8,
    id: []u8,
    created_at: []u8,
    name: []u8,
    server: []u8,
    type_id: []u8,
    xray_prot: []u8,
    identity: []u8,
    primary: []u8,
    secondary: []u8,
    profile_id: []u8,
    source_scope: []u8,

    fn deinit(self: *CompareNode, allocator: std.mem.Allocator) void {
        allocator.free(self.raw_json);
        allocator.free(self.id);
        allocator.free(self.created_at);
        allocator.free(self.name);
        allocator.free(self.server);
        allocator.free(self.type_id);
        allocator.free(self.xray_prot);
        allocator.free(self.identity);
        allocator.free(self.primary);
        allocator.free(self.secondary);
        allocator.free(self.profile_id);
        allocator.free(self.source_scope);
    }
};

fn canonicalSourceMetaAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !struct {
    airport_identity: []u8,
    source_scope: []u8,
    source_url_hash: []u8,
} {
    const source = (try jsonObjectTextAlloc(allocator, obj, "_source")) orelse try allocator.dupe(u8, "");
    defer allocator.free(source);
    const source_url_hash = (try jsonObjectTextAlloc(allocator, obj, "_source_url_hash")) orelse try allocator.dupe(u8, "");
    errdefer allocator.free(source_url_hash);
    const profile_id = (try jsonObjectTextAlloc(allocator, obj, "_profile_id")) orelse try allocator.dupe(u8, "");
    defer allocator.free(profile_id);

    if (std.mem.eql(u8, source, "subscribe")) {
        const raw_group = (try jsonObjectTextAlloc(allocator, obj, "group")) orelse try allocator.dupe(u8, "");
        defer allocator.free(raw_group);
        const normalized_group = try normalizeGroupLabelAlloc(allocator, raw_group);
        defer if (normalized_group) |value| allocator.free(value);
        const airport_identity = if (normalized_group) |value|
            try identitySlugifyAlloc(allocator, value, "sub")
        else if (try jsonObjectTextAlloc(allocator, obj, "_airport_identity")) |value|
            value
        else
            try allocator.dupe(u8, "sub");
        errdefer allocator.free(airport_identity);
        const source_scope = if (profile_id.len > 0)
            try std.fmt.allocPrint(allocator, "profile_{s}", .{profile_id})
        else if (source_url_hash.len > 0)
            try std.fmt.allocPrint(allocator, "{s}_{s}", .{ airport_identity, source_url_hash })
        else
            try allocator.dupe(u8, airport_identity);
        errdefer allocator.free(source_scope);
        return .{
            .airport_identity = airport_identity,
            .source_scope = source_scope,
            .source_url_hash = source_url_hash,
        };
    }

    const existing_scope = (try jsonObjectTextAlloc(allocator, obj, "_source_scope")) orelse try allocator.dupe(u8, "local");
    errdefer allocator.free(existing_scope);
    const existing_airport = (try jsonObjectTextAlloc(allocator, obj, "_airport_identity")) orelse try allocator.dupe(u8, if (std.mem.eql(u8, existing_scope, "local")) "local" else existing_scope);
    errdefer allocator.free(existing_airport);
    return .{
        .airport_identity = existing_airport,
        .source_scope = existing_scope,
        .source_url_hash = source_url_hash,
    };
}

fn firstJsonObjectTextAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap, keys: []const []const u8) !?[]u8 {
    for (keys) |key| {
        if (try jsonObjectTextAlloc(allocator, obj, key)) |value| return value;
    }
    return null;
}

fn writeCanonicalCompareValue(writer: anytype, allocator: std.mem.Allocator, key: []const u8, value: std.json.Value) !void {
    if (value == .string) {
        const raw = value.string;
        if (std.mem.eql(u8, key, "password") or std.mem.eql(u8, key, "naive_pass")) {
            if (try maybeDecodeBase64PrintableAlloc(allocator, raw)) |decoded| {
                defer allocator.free(decoded);
                try writeJsonString(writer, decoded);
                return;
            }
        }
        if (std.mem.eql(u8, key, "v2ray_json") or std.mem.eql(u8, key, "xray_json") or std.mem.eql(u8, key, "tuic_json")) {
            var candidate = try allocator.dupe(u8, raw);
            defer allocator.free(candidate);
            if (try maybeDecodeBase64JsonAlloc(allocator, raw)) |decoded| {
                allocator.free(candidate);
                candidate = decoded;
            }
            if (looksLikeJson(candidate)) {
                var parsed = std.json.parseFromSlice(std.json.Value, allocator, candidate, .{}) catch null;
                if (parsed) |*tree| {
                    defer tree.deinit();
                    try writer.print("{f}", .{std.json.fmt(tree.value, .{})});
                    return;
                }
            }
            try writeJsonString(writer, candidate);
            return;
        }
    }
    try writeCanonicalIdentityValue(writer, value);
}

fn buildCanonicalCompareSecondaryPayloadAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap) ![]u8 {
    var keys = std.ArrayList([]const u8){};
    defer keys.deinit(allocator);
    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.mem.eql(u8, key, "name") or std.mem.eql(u8, key, "group") or std.mem.eql(u8, key, "mode")) continue;
        if (key.len > 0 and key[0] == '_') continue;
        if (std.mem.eql(u8, key, "server_ip") or std.mem.eql(u8, key, "latency") or std.mem.eql(u8, key, "ping")) continue;
        try keys.append(allocator, key);
    }
    std.mem.sort([]const u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    try writer.writeAll("{");
    var first = true;
    for (keys.items) |key| {
        const value = obj.get(key) orelse continue;
        if (first) {
            first = false;
        } else {
            try writer.writeAll(",");
        }
        try writeJsonString(writer, key);
        try writer.writeAll(":");
        try writeCanonicalCompareValue(writer, allocator, key, value);
    }
    try writer.writeAll("}");
    return try out.toOwnedSlice(allocator);
}

fn parseCompareNodeAlloc(allocator: std.mem.Allocator, line: []const u8, keep_raw: bool) !CompareNode {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidArguments;
    const obj = parsed.value.object;

    const source_meta = try canonicalSourceMetaAlloc(allocator, obj);
    defer allocator.free(source_meta.airport_identity);
    defer allocator.free(source_meta.source_scope);
    defer allocator.free(source_meta.source_url_hash);
    const name = (try jsonObjectTextAlloc(allocator, obj, "name")) orelse try allocator.dupe(u8, "");
    errdefer allocator.free(name);
    const primary_input = try std.fmt.allocPrint(allocator, "{s}\x1f{s}", .{ source_meta.source_scope, name });
    defer allocator.free(primary_input);
    const primary = try identityHashHexAlloc(allocator, primary_input);
    errdefer allocator.free(primary);
    const secondary_payload = try buildCanonicalCompareSecondaryPayloadAlloc(allocator, obj);
    defer allocator.free(secondary_payload);
    const secondary = try identityHashHexAlloc(allocator, secondary_payload);
    errdefer allocator.free(secondary);
    const identity = try std.fmt.allocPrint(allocator, "{s}_{s}", .{ primary, secondary });
    errdefer allocator.free(identity);

    return .{
        .raw_json = if (keep_raw) try allocator.dupe(u8, line) else try allocator.dupe(u8, ""),
        .id = try allocator.dupe(u8, jsonObjectString(obj, "_id") orelse ""),
        .created_at = blk: {
            const created = try jsonObjectTextAlloc(allocator, obj, "_created_at");
            break :blk if (created) |value| value else try allocator.dupe(u8, "");
        },
        .name = name,
        .server = blk: {
            const value = try firstJsonObjectTextAlloc(allocator, obj, &.{ "server", "hy2_server", "naive_server", "anytls_server", "mieru_server" });
            break :blk if (value) |text| text else try allocator.dupe(u8, "");
        },
        .type_id = blk: {
            const value = try jsonObjectTextAlloc(allocator, obj, "type");
            break :blk if (value) |text| text else try allocator.dupe(u8, "");
        },
        .xray_prot = blk: {
            const value = try jsonObjectTextAlloc(allocator, obj, "xray_prot");
            break :blk if (value) |text| text else try allocator.dupe(u8, "");
        },
        .identity = identity,
        .primary = primary,
        .secondary = secondary,
        .profile_id = blk: {
            const value = try jsonObjectTextAlloc(allocator, obj, "_profile_id");
            break :blk if (value) |text| text else try allocator.dupe(u8, "");
        },
        .source_scope = try allocator.dupe(u8, source_meta.source_scope),
    };
}

const CompiledKeywordToken = struct {
    text: []u8,
    regex_buf: ?[]align(16) u8 = null,

    fn deinit(self: *CompiledKeywordToken, allocator: std.mem.Allocator) void {
        if (self.regex_buf) |buf| {
            const re_ptr: *c_regex.regex_t = @ptrCast(buf.ptr);
            c_regex.regfree(re_ptr);
            allocator.free(buf);
        }
        allocator.free(self.text);
    }
};

fn hasRegexMeta(token: []const u8) bool {
    for (token) |c| {
        switch (c) {
            '[', ']', '(', ')', '{', '}', '*', '+', '?', '^', '$', '\\', '.' => return true,
            else => {},
        }
    }
    return false;
}

const KeywordFilter = struct {
    tokens: std.ArrayList(CompiledKeywordToken),

    fn init(allocator: std.mem.Allocator, pattern: ?[]const u8) !KeywordFilter {
        var filter = KeywordFilter{ .tokens = std.ArrayList(CompiledKeywordToken){} };
        errdefer filter.deinit(allocator);
        if (pattern) |value| {
            var start: usize = 0;
            var paren_depth: usize = 0;
            var brace_depth: usize = 0;
            var in_class = false;
            var escaped = false;
            var i: usize = 0;
            while (i <= value.len) : (i += 1) {
                var is_split = (i == value.len);
                if (!is_split) {
                    const ch = value[i];
                    if (escaped) {
                        escaped = false;
                    } else if (ch == '\\') {
                        escaped = true;
                    } else if (in_class) {
                        if (ch == ']') in_class = false;
                    } else if (ch == '[') {
                        in_class = true;
                    } else if (ch == '(') {
                        paren_depth += 1;
                    } else if (ch == ')' and paren_depth > 0) {
                        paren_depth -= 1;
                    } else if (ch == '{') {
                        brace_depth += 1;
                    } else if (ch == '}' and brace_depth > 0) {
                        brace_depth -= 1;
                    } else if ((ch == '|' or ch == ',') and paren_depth == 0 and brace_depth == 0) {
                        is_split = true;
                    }
                }
                if (is_split) {
                    const part = std.mem.trim(u8, value[start..i], " \t\r\n");
                    if (part.len > 0) {
                        var item = CompiledKeywordToken{
                            .text = try allocator.dupe(u8, part),
                            .regex_buf = null,
                        };
                        if (hasRegexMeta(part)) {
                            const c_pat = try allocator.dupeZ(u8, part);
                            defer allocator.free(c_pat);
                            const buf = try allocator.alignedAlloc(u8, .@"16", 256);
                            @memset(buf, 0);
                            const re_ptr: *c_regex.regex_t = @ptrCast(buf.ptr);
                            const flags: c_int = c_regex.REG_EXTENDED | c_regex.REG_ICASE | c_regex.REG_NOSUB;
                            if (c_regex.regcomp(re_ptr, c_pat.ptr, flags) == 0) {
                                item.regex_buf = buf;
                            } else {
                                allocator.free(buf);
                            }
                        }
                        try filter.tokens.append(allocator, item);
                    }
                    start = i + 1;
                }
            }
        }
        return filter;
    }

    fn deinit(self: *KeywordFilter, allocator: std.mem.Allocator) void {
        for (self.tokens.items) |*token| token.deinit(allocator);
        self.tokens.deinit(allocator);
    }

    fn enabled(self: *const KeywordFilter) bool {
        return self.tokens.items.len > 0;
    }

    fn matches(self: *const KeywordFilter, text: []const u8) bool {
        if (self.tokens.items.len == 0) return false;
        var text_z_stack: [2048]u8 = undefined;
        var text_z_heap: ?[:0]u8 = null;
        defer if (text_z_heap) |buf| std.heap.c_allocator.free(buf);
        var text_z_ptr: ?[*:0]const u8 = null;

        for (self.tokens.items) |*token| {
            if (token.regex_buf) |buf| {
                if (text_z_ptr == null) {
                    if (text.len < text_z_stack.len) {
                        @memcpy(text_z_stack[0..text.len], text);
                        text_z_stack[text.len] = 0;
                        text_z_ptr = @ptrCast(&text_z_stack[0]);
                    } else {
                        if (std.heap.c_allocator.dupeZ(u8, text)) |heap_z| {
                            text_z_heap = heap_z;
                            text_z_ptr = heap_z.ptr;
                        } else |_| {}
                    }
                }
                if (text_z_ptr) |ptr| {
                    const re_ptr: *const c_regex.regex_t = @ptrCast(buf.ptr);
                    if (c_regex.regexec(re_ptr, ptr, 0, null, 0) == 0) return true;
                }
            }
            if (keywordTokenMatches(text, token.text)) return true;
        }
        return false;
    }
};

fn keywordTokenMatches(text: []const u8, token: []const u8) bool {
    if (token.len == 0) return false;
    if (isShortAsciiCode(token)) {
        if (containsShortAsciiCode(text, token)) return true;
        return keywordAliasMatches(text, token);
    }
    if (std.mem.indexOf(u8, text, token) != null) return true;
    if (token.len >= 3 and containsAsciiCaseFold(text, token)) return true;
    return keywordAliasMatches(text, token);
}

fn containsAsciiCaseFold(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var idx: usize = 0;
    while (idx + needle.len <= haystack.len) : (idx += 1) {
        var matched = true;
        var offset: usize = 0;
        while (offset < needle.len) : (offset += 1) {
            if (std.ascii.toLower(haystack[idx + offset]) != std.ascii.toLower(needle[offset])) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

fn isShortAsciiCode(value: []const u8) bool {
    if (value.len != 2) return false;
    return std.ascii.isAlphabetic(value[0]) and std.ascii.isAlphabetic(value[1]);
}

fn containsShortAsciiCode(haystack: []const u8, code: []const u8) bool {
    if (!isShortAsciiCode(code) or code.len > haystack.len) return false;
    var idx: usize = 0;
    while (idx + code.len <= haystack.len) : (idx += 1) {
        var matched = true;
        var offset: usize = 0;
        while (offset < code.len) : (offset += 1) {
            if (std.ascii.toLower(haystack[idx + offset]) != std.ascii.toLower(code[offset])) {
                matched = false;
                break;
            }
        }
        if (!matched) continue;

        if (idx > 0 and std.ascii.isAlphanumeric(haystack[idx - 1])) continue;
        const after_idx = idx + code.len;
        if (after_idx < haystack.len and std.ascii.isAlphabetic(haystack[after_idx])) continue;
        return true;
    }
    return false;
}

const KeywordAliasGroup = struct {
    aliases: []const []const u8,
};

const keyword_alias_groups = [_]KeywordAliasGroup{
    .{ .aliases = &[_][]const u8{ "香港", "Hong Kong", "HongKong", "Hong", "HK" } },
    .{ .aliases = &[_][]const u8{ "新加坡", "Singapore", "Sing", "SG" } },
    .{ .aliases = &[_][]const u8{ "美国", "美國", "United States", "UnitedStates", "USA", "US", "America" } },
    .{ .aliases = &[_][]const u8{ "日本", "Japan", "JP" } },
    .{ .aliases = &[_][]const u8{ "台湾", "台灣", "Taiwan", "TW" } },
    .{ .aliases = &[_][]const u8{ "韩国", "韓國", "Korea", "KR" } },
    .{ .aliases = &[_][]const u8{ "英国", "英國", "United Kingdom", "UnitedKingdom", "UK", "GB", "Britain" } },
    .{ .aliases = &[_][]const u8{ "德国", "德國", "Germany", "DE" } },
    .{ .aliases = &[_][]const u8{ "法国", "法國", "France", "FR" } },
    .{ .aliases = &[_][]const u8{ "荷兰", "荷蘭", "Netherlands", "Holland", "NL" } },
    .{ .aliases = &[_][]const u8{ "加拿大", "Canada", "CA" } },
    .{ .aliases = &[_][]const u8{ "澳大利亚", "澳大利亞", "澳洲", "Australia", "AU" } },
    .{ .aliases = &[_][]const u8{ "俄罗斯", "俄羅斯", "Russia", "RU" } },
};

fn keywordAliasMatches(text: []const u8, token: []const u8) bool {
    for (keyword_alias_groups) |group| {
        var token_in_group = false;
        for (group.aliases) |alias| {
            if (stringEqualsIgnoreCase(token, alias) or (alias.len >= 3 and containsAsciiCaseFold(token, alias))) {
                token_in_group = true;
                break;
            }
        }
        if (!token_in_group) continue;
        for (group.aliases) |alias| {
            if (isShortAsciiCode(alias)) {
                if (containsShortAsciiCode(text, alias)) return true;
                continue;
            }
            if (std.mem.indexOf(u8, text, alias) != null) return true;
            if (alias.len >= 3 and containsAsciiCaseFold(text, alias)) return true;
        }
    }
    return false;
}

fn shouldKeepRenderedNode(allocator: std.mem.Allocator, node: CompareNode, exclude_filter: *const KeywordFilter, include_filter: *const KeywordFilter, keep_info_node: bool) !bool {
    if (!keep_info_node and isInfoNodeName(node.name)) return false;
    if (!exclude_filter.enabled() and !include_filter.enabled()) return true;
    const haystack = try std.fmt.allocPrint(allocator, "{s} {s}", .{ node.name, node.server });
    defer allocator.free(haystack);
    const exclude_hit = exclude_filter.matches(node.name) or exclude_filter.matches(node.server) or exclude_filter.matches(haystack);
    const include_hit = include_filter.matches(node.name) or include_filter.matches(node.server) or include_filter.matches(haystack);
    if (exclude_filter.enabled() and include_filter.enabled()) return !exclude_hit and include_hit;
    if (exclude_filter.enabled()) return !exclude_hit;
    return include_hit;
}

test "keyword filter matches ascii case and region aliases" {
    const allocator = std.testing.allocator;
    var include_hong = try KeywordFilter.init(allocator, "Hong");
    defer include_hong.deinit(allocator);
    try std.testing.expect(include_hong.matches("🇭🇰 Hong Kong 01 example.com"));
    try std.testing.expect(include_hong.matches("🇭🇰 hong kong 01 example.com"));
    try std.testing.expect(include_hong.matches("🇭🇰 香港 01 example.com"));

    var include_cn = try KeywordFilter.init(allocator, "香港");
    defer include_cn.deinit(allocator);
    try std.testing.expect(include_cn.matches("🇭🇰 Hong Kong 01 example.com"));

    var include_sg_us = try KeywordFilter.init(allocator, "新加坡|美国");
    defer include_sg_us.deinit(allocator);
    try std.testing.expect(include_sg_us.matches("🇸🇬 Singapore 01 example.com"));
    try std.testing.expect(include_sg_us.matches("🇺🇸 USA Seattle 01 example.com"));
    try std.testing.expect(include_sg_us.matches("US01 example.com"));
    try std.testing.expect(!include_sg_us.matches("🇦🇺 Australia Sydney 01 example.com"));
    try std.testing.expect(!include_sg_us.matches("🇷🇺 RUS Moscow 01 example.com"));

    var include_hk = try KeywordFilter.init(allocator, "HK");
    defer include_hk.deinit(allocator);
    try std.testing.expect(include_hk.matches("HK01 example.com"));
    try std.testing.expect(include_hk.matches("Hong Kong 01 example.com"));
    try std.testing.expect(!include_hk.matches("HKG transit example.com"));
}

fn loadCompareNodesAlloc(allocator: std.mem.Allocator, path: []const u8, keep_raw: bool) ![]CompareNode {
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    const raw = try readStreamCompatAlloc(allocator, file, max_input_size);
    defer allocator.free(raw);

    var nodes = std.ArrayList(CompareNode){};
    errdefer {
        for (nodes.items) |*node| node.deinit(allocator);
        nodes.deinit(allocator);
    }

    var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t");
        if (line.len == 0) continue;
        try nodes.append(allocator, try parseCompareNodeAlloc(allocator, line, keep_raw));
    }
    return try nodes.toOwnedSlice(allocator);
}

const IdentityMatchField = enum { identity, primary, profile_name, profile_secondary, scope_secondary };

fn countUnmatchedIdentity(nodes: []const CompareNode, used: []bool, field: IdentityMatchField, a: CompareNode) usize {
    var count: usize = 0;
    for (nodes, 0..) |node, idx| {
        if (used[idx]) continue;
        const matched = switch (field) {
            .identity => a.identity.len > 0 and std.mem.eql(u8, a.identity, node.identity),
            .primary => a.primary.len > 0 and std.mem.eql(u8, a.primary, node.primary),
            .profile_name => a.profile_id.len > 0 and a.name.len > 0 and std.mem.eql(u8, a.profile_id, node.profile_id) and std.mem.eql(u8, a.name, node.name),
            .profile_secondary => a.secondary.len > 0 and a.profile_id.len > 0 and std.mem.eql(u8, a.secondary, node.secondary) and std.mem.eql(u8, a.profile_id, node.profile_id),
            .scope_secondary => a.secondary.len > 0 and a.source_scope.len > 0 and std.mem.eql(u8, a.secondary, node.secondary) and std.mem.eql(u8, a.source_scope, node.source_scope),
        };
        if (matched) count += 1;
    }
    return count;
}

fn findUnmatchedIdentity(nodes: []const CompareNode, used: []bool, field: IdentityMatchField, a: CompareNode) ?usize {
    for (nodes, 0..) |node, idx| {
        if (used[idx]) continue;
        const matched = switch (field) {
            .identity => a.identity.len > 0 and std.mem.eql(u8, a.identity, node.identity),
            .primary => a.primary.len > 0 and std.mem.eql(u8, a.primary, node.primary),
            .profile_name => a.profile_id.len > 0 and a.name.len > 0 and std.mem.eql(u8, a.profile_id, node.profile_id) and std.mem.eql(u8, a.name, node.name),
            .profile_secondary => a.secondary.len > 0 and a.profile_id.len > 0 and std.mem.eql(u8, a.secondary, node.secondary) and std.mem.eql(u8, a.profile_id, node.profile_id),
            .scope_secondary => a.secondary.len > 0 and a.source_scope.len > 0 and std.mem.eql(u8, a.secondary, node.secondary) and std.mem.eql(u8, a.source_scope, node.source_scope),
        };
        if (matched) return idx;
    }
    return null;
}

fn emitCompareLine(writer: anytype, reason: []const u8, old_node: ?CompareNode, new_node: ?CompareNode) !void {
    try writer.writeAll(reason);
    try writer.writeAll("\t");
    try writer.writeAll(if (old_node) |n| n.id else "");
    try writer.writeAll("\t");
    try writer.writeAll(if (new_node) |n| n.id else "");
    try writer.writeAll("\t");
    try writer.writeAll(if (new_node) |n| n.type_id else if (old_node) |n| n.type_id else "");
    try writer.writeAll("\t");
    try writer.writeAll(if (new_node) |n| n.xray_prot else if (old_node) |n| n.xray_prot else "");
    try writer.writeAll("\t");
    try writer.writeAll(if (old_node) |n| n.name else "");
    try writer.writeAll("\t");
    try writer.writeAll(if (new_node) |n| n.name else "");
    try writer.writeAll("\n");
}

const DiffSummary = struct {
    param: usize = 0,
    rename: usize = 0,
    deleted: usize = 0,
    new: usize = 0,
};

fn writeCompareDiff(writer: anytype, allocator: std.mem.Allocator, old_nodes: []const CompareNode, new_nodes: []const CompareNode) !DiffSummary {
    const old_used = try allocator.alloc(bool, old_nodes.len);
    defer allocator.free(old_used);
    @memset(old_used, false);
    const new_used = try allocator.alloc(bool, new_nodes.len);
    defer allocator.free(new_used);
    @memset(new_used, false);
    var summary = DiffSummary{};

    for (old_nodes, 0..) |old_node, old_idx| {
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .identity, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
    }

    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .primary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .primary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        try emitCompareLine(writer, "param", old_node, new_nodes[new_idx]);
        summary.param += 1;
    }

    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .profile_name, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .profile_name, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        try emitCompareLine(writer, "param", old_node, new_nodes[new_idx]);
        summary.param += 1;
    }

    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .profile_secondary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .profile_secondary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        if (!std.mem.eql(u8, old_node.name, new_nodes[new_idx].name)) {
            try emitCompareLine(writer, "rename", old_node, new_nodes[new_idx]);
            summary.rename += 1;
        }
    }

    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .scope_secondary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .scope_secondary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        if (!std.mem.eql(u8, old_node.name, new_nodes[new_idx].name)) {
            try emitCompareLine(writer, "rename", old_node, new_nodes[new_idx]);
            summary.rename += 1;
        }
    }

    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        try emitCompareLine(writer, "deleted", old_node, null);
        summary.deleted += 1;
    }
    for (new_nodes, 0..) |new_node, new_idx| {
        if (new_used[new_idx]) continue;
        try emitCompareLine(writer, "new", null, new_node);
        summary.new += 1;
    }
    return summary;
}

fn runCompareFancyss(allocator: std.mem.Allocator, options: Options) !void {
    const old_path = options.old_input orelse return error.InvalidArguments;
    const new_path = options.new_input orelse return error.InvalidArguments;
    const old_nodes = try loadCompareNodesAlloc(allocator, old_path, false);
    defer {
        for (old_nodes) |*node| node.deinit(allocator);
        allocator.free(old_nodes);
    }
    const new_nodes = try loadCompareNodesAlloc(allocator, new_path, false);
    defer {
        for (new_nodes) |*node| node.deinit(allocator);
        allocator.free(new_nodes);
    }

    const writer_file = if (options.output) |path|
        try std.fs.cwd().createFile(path, .{ .truncate = true })
    else
        null;
    defer if (writer_file) |*file| file.close();
    const writer = if (writer_file) |file|
        file.deprecatedWriter()
    else
        std.fs.File.stdout().deprecatedWriter();

    const summary = try writeCompareDiffWithFormat(writer, allocator, old_nodes, new_nodes, options.diff_format);
    if (options.diff_summary_output) |summary_path| {
        var summary_file = try std.fs.cwd().createFile(summary_path, .{ .truncate = true });
        defer summary_file.close();
        try summary_file.deprecatedWriter().print(
            "{{\"param\":{d},\"rename\":{d},\"new\":{d},\"deleted\":{d}}}\n",
            .{ summary.param, summary.rename, summary.new, summary.deleted },
        );
    }
}

fn parseBoolArg(value: []const u8) bool {
    return std.mem.eql(u8, value, "1") or
        stringEqualsIgnoreCase(value, "true") or
        stringEqualsIgnoreCase(value, "yes") or
        stringEqualsIgnoreCase(value, "on");
}

fn startsWithIgnoreAsciiCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i < needle.len) : (i += 1) {
        if (std.ascii.toLower(haystack[i]) != std.ascii.toLower(needle[i])) return false;
    }
    return true;
}

fn isInfoNodeName(name: []const u8) bool {
    return startsWithIgnoreAsciiCase(name, "Expire:") or
        startsWithIgnoreAsciiCase(name, "Expire：") or
        startsWithIgnoreAsciiCase(name, "Traffic:") or
        startsWithIgnoreAsciiCase(name, "Traffic：") or
        startsWithIgnoreAsciiCase(name, "Sync:") or
        startsWithIgnoreAsciiCase(name, "Sync：") or
        std.mem.startsWith(u8, name, "剩余流量:") or
        std.mem.startsWith(u8, name, "剩余流量：") or
        std.mem.startsWith(u8, name, "套餐到期:") or
        std.mem.startsWith(u8, name, "套餐到期：") or
        std.mem.startsWith(u8, name, "订阅到期:") or
        std.mem.startsWith(u8, name, "订阅到期：") or
        std.mem.startsWith(u8, name, "到期时间:") or
        std.mem.startsWith(u8, name, "到期时间：") or
        std.mem.startsWith(u8, name, "流量重置:") or
        std.mem.startsWith(u8, name, "流量重置：") or
        std.mem.startsWith(u8, name, "距离下次重置") or
        std.mem.startsWith(u8, name, "更新于:") or
        std.mem.startsWith(u8, name, "更新于：") or
        std.mem.startsWith(u8, name, "更新时间:") or
        std.mem.startsWith(u8, name, "更新时间：");
}

fn writeParseLogs(writer: anytype, nodes: []const NormalizedNode, level: LogLevel) !void {
    if (level == .none) return;

    var ss_count: usize = 0;
    var ssr_count: usize = 0;
    var vmess_count: usize = 0;
    var vless_count: usize = 0;
    var trojan_count: usize = 0;
    var naive_count: usize = 0;
    var tuic_count: usize = 0;
    var hy2_count: usize = 0;
    var anytls_count: usize = 0;
    var mieru_count: usize = 0;

    for (nodes) |node| {
        if (std.mem.eql(u8, node.scheme, "ss")) ss_count += 1
        else if (std.mem.eql(u8, node.scheme, "ssr")) ssr_count += 1
        else if (std.mem.eql(u8, node.scheme, "vmess")) vmess_count += 1
        else if (std.mem.eql(u8, node.scheme, "vless")) vless_count += 1
        else if (std.mem.eql(u8, node.scheme, "trojan")) trojan_count += 1
        else if (std.mem.eql(u8, node.scheme, "naive+https") or std.mem.eql(u8, node.scheme, "naive+quic")) naive_count += 1
        else if (std.mem.eql(u8, node.scheme, "tuic")) tuic_count += 1
        else if (std.mem.eql(u8, node.scheme, "hy2") or std.mem.eql(u8, node.scheme, "hysteria2")) hy2_count += 1
        else if (std.mem.eql(u8, node.scheme, "anytls")) anytls_count += 1
        else if (std.mem.eql(u8, node.scheme, "mieru") or std.mem.eql(u8, node.scheme, "mierus")) mieru_count += 1;
    }

    try writer.print("SUMMARY\tTOTAL\t{d}\n", .{nodes.len});
    if (ss_count > 0) try writer.print("SUMMARY\tSS\t{d}\n", .{ss_count});
    if (ssr_count > 0) try writer.print("SUMMARY\tSSR\t{d}\n", .{ssr_count});
    if (vmess_count > 0) try writer.print("SUMMARY\tVMESS\t{d}\n", .{vmess_count});
    if (vless_count > 0) try writer.print("SUMMARY\tVLESS\t{d}\n", .{vless_count});
    if (trojan_count > 0) try writer.print("SUMMARY\tTROJAN\t{d}\n", .{trojan_count});
    if (naive_count > 0) try writer.print("SUMMARY\tNAIVE\t{d}\n", .{naive_count});
    if (tuic_count > 0) try writer.print("SUMMARY\tTUIC\t{d}\n", .{tuic_count});
    if (hy2_count > 0) try writer.print("SUMMARY\tHY2\t{d}\n", .{hy2_count});
    if (anytls_count > 0) try writer.print("SUMMARY\tANYTLS\t{d}\n", .{anytls_count});
    if (mieru_count > 0) try writer.print("SUMMARY\tMIERU\t{d}\n", .{mieru_count});

    if (level != .verbose) return;
    for (nodes) |node| {
        try writer.writeAll("NODE\t");
        try writer.writeAll(node.scheme);
        try writer.writeAll("\t");
        try writer.writeAll(node.name);
        try writer.writeAll("\n");
    }
}

const IdentityMeta = struct {
    airport_identity: []u8,
    source_scope: []u8,
    source_url_hash: []u8,
};

fn makeCksumTable() [256]u32 {
    var table: [256]u32 = undefined;
    const poly: u32 = 0x04C11DB7;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        var crc: u32 = @as(u32, @intCast(i)) << 24;
        var bit: usize = 0;
        while (bit < 8) : (bit += 1) {
            if ((crc & 0x80000000) != 0) {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
        }
        table[i] = crc;
    }
    return table;
}

const cksum_table = blk: {
    @setEvalBranchQuota(10000);
    break :blk makeCksumTable();
};

fn identityHashHexAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var crc: u32 = 0;
    for (input) |byte| {
        const idx: u8 = @intCast(((crc >> 24) ^ @as(u32, byte)) & 0xff);
        crc = (crc << 8) ^ cksum_table[idx];
    }
    var remaining = input.len;
    while (remaining != 0) {
        const len_byte: u8 = @intCast(remaining & 0xff);
        const idx: u8 = @intCast(((crc >> 24) ^ @as(u32, len_byte)) & 0xff);
        crc = (crc << 8) ^ cksum_table[idx];
        remaining >>= 8;
    }
    crc = ~crc;
    return try std.fmt.allocPrint(allocator, "{x:0>8}", .{crc});
}

fn identitySlugifyAlloc(allocator: std.mem.Allocator, raw: []const u8, fallback: []const u8) ![]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    var prev_sep = false;
    for (raw) |byte| {
        const ch = std.ascii.toLower(byte);
        if ((ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9')) {
            try out.append(allocator, ch);
            prev_sep = false;
        } else if (!prev_sep and out.items.len > 0) {
            try out.append(allocator, '_');
            prev_sep = true;
        }
    }
    while (out.items.len > 0 and out.items[out.items.len - 1] == '_') {
        _ = out.pop();
    }
    if (out.items.len == 0) {
        return try allocator.dupe(u8, fallback);
    }
    return try out.toOwnedSlice(allocator);
}

fn writeCanonicalIdentityValue(writer: anytype, value: std.json.Value) !void {
    switch (value) {
        .null => try writer.writeAll("null"),
        .bool => |b| try writer.writeAll(if (b) "true" else "false"),
        .integer => |v| try writer.print("{}", .{v}),
        .float => |v| try writer.print("{d}", .{v}),
        .number_string => |v| try writer.writeAll(v),
        .string => |v| try writeJsonString(writer, v),
        else => try writer.print("{f}", .{std.json.fmt(value, .{})}),
    }
}

fn buildIdentitySecondaryPayloadAlloc(allocator: std.mem.Allocator, base_json: []const u8) ![]u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, base_json, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidUri;

    var keys = std.ArrayList([]const u8){};
    defer keys.deinit(allocator);
    var it = parsed.value.object.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.mem.eql(u8, key, "name") or std.mem.eql(u8, key, "group") or std.mem.eql(u8, key, "mode")) continue;
        try keys.append(allocator, key);
    }
    std.mem.sort([]const u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    try writer.writeAll("{");
    var first = true;
    for (keys.items) |key| {
        const value = parsed.value.object.get(key) orelse continue;
        if (first) {
            first = false;
        } else {
            try writer.writeAll(",");
        }
        try writeJsonString(writer, key);
        try writer.writeAll(":");
        try writeCanonicalIdentityValue(writer, value);
    }
    try writer.writeAll("}");
    return try out.toOwnedSlice(allocator);
}

fn buildIdentityMetaAlloc(allocator: std.mem.Allocator, base_json: []const u8, node: NormalizedNode, options: Options) !IdentityMeta {
    const source_tag = options.source_tag orelse "sub";
    const normalized_group_label = try extractNormalizedGroupLabelAlloc(allocator, base_json);
    const airport_label = blk: {
        if (normalized_group_label) |label| break :blk label;
        if (options.group) |value| break :blk try allocator.dupe(u8, value);
        break :blk try allocator.dupe(u8, source_tag);
    };
    defer allocator.free(airport_label);
    const airport_identity = if (options.airport_identity) |value|
        blk: {
            if (airport_label.len > 0) {
                break :blk try identitySlugifyAlloc(allocator, airport_label, source_tag);
            }
            break :blk try allocator.dupe(u8, value);
        }
    else
        try identitySlugifyAlloc(allocator, airport_label, source_tag);
    errdefer allocator.free(airport_identity);
    const source_url_hash = if (options.source_url_hash) |value|
        try allocator.dupe(u8, value)
    else
        try allocator.dupe(u8, "");
    errdefer allocator.free(source_url_hash);
    const source_scope = if (options.profile_id) |profile_id|
        try std.fmt.allocPrint(allocator, "profile_{s}", .{profile_id})
    else if (options.source_scope) |value|
        try allocator.dupe(u8, value)
    else if (source_url_hash.len > 0)
        try std.fmt.allocPrint(allocator, "{s}_{s}", .{ airport_identity, source_url_hash })
    else
        try allocator.dupe(u8, airport_identity);
    errdefer allocator.free(source_scope);

    _ = node;
    return .{
        .airport_identity = airport_identity,
        .source_scope = source_scope,
        .source_url_hash = source_url_hash,
    };
}

fn extractNormalizedGroupLabelAlloc(allocator: std.mem.Allocator, base_json: []const u8) !?[]u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, base_json, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const raw_group = jsonObjectString(parsed.value.object, "group") orelse return null;
    return try normalizeGroupLabelAlloc(allocator, raw_group);
}

fn normalizeGroupLabelAlloc(allocator: std.mem.Allocator, raw_group: []const u8) !?[]u8 {
    const trimmed = std.mem.trim(u8, raw_group, " \t\r\n");
    if (trimmed.len == 0) return null;
    if (std.mem.eql(u8, trimmed, "null") or std.mem.eql(u8, trimmed, "_")) return null;

    const last_us = std.mem.lastIndexOfScalar(u8, trimmed, '_');
    const base = if (last_us) |idx|
        trimmed[0..idx]
    else
        trimmed;
    const normalized = std.mem.trim(u8, base, " \t\r\n");
    if (normalized.len == 0) return null;
    if (std.mem.eql(u8, normalized, "null") or std.mem.eql(u8, normalized, "_")) return null;
    return try allocator.dupe(u8, normalized);
}

fn appendIdentityFieldsAlloc(allocator: std.mem.Allocator, base_json: []const u8, node: NormalizedNode, options: Options) ![]u8 {
    if (base_json.len < 2 or base_json[base_json.len - 1] != '}') {
        return try allocator.dupe(u8, base_json);
    }
    const meta = try buildIdentityMetaAlloc(allocator, base_json, node, options);
    defer allocator.free(meta.airport_identity);
    defer allocator.free(meta.source_scope);
    defer allocator.free(meta.source_url_hash);

    const primary_input = try std.fmt.allocPrint(allocator, "{s}\x1f{s}", .{ meta.source_scope, node.name });
    defer allocator.free(primary_input);
    const primary = try identityHashHexAlloc(allocator, primary_input);
    defer allocator.free(primary);

    const secondary_payload = try buildIdentitySecondaryPayloadAlloc(allocator, base_json);
    defer allocator.free(secondary_payload);
    const secondary = try identityHashHexAlloc(allocator, secondary_payload);
    defer allocator.free(secondary);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    try writer.writeAll(base_json[0 .. base_json.len - 1]);
    if (base_json.len > 2) {
        try writer.writeAll(",");
    }
    try writeJsonString(writer, "_source");
    try writer.writeAll(":");
    try writeJsonString(writer, "subscribe");
    if (options.profile_id) |profile_id| {
        try writer.writeAll(",");
        try writeJsonString(writer, "_profile_id");
        try writer.writeAll(":");
        try writeJsonString(writer, profile_id);
    }
    try writer.writeAll(",");
    try writeJsonString(writer, "_airport_identity");
    try writer.writeAll(":");
    try writeJsonString(writer, meta.airport_identity);
    try writer.writeAll(",");
    try writeJsonString(writer, "_source_scope");
    try writer.writeAll(":");
    try writeJsonString(writer, meta.source_scope);
    try writer.writeAll(",");
    try writeJsonString(writer, "_source_url_hash");
    try writer.writeAll(":");
    try writeJsonString(writer, meta.source_url_hash);
    try writer.writeAll(",");
    try writeJsonString(writer, "_identity_primary");
    try writer.writeAll(":");
    try writeJsonString(writer, primary);
    try writer.writeAll(",");
    try writeJsonString(writer, "_identity_secondary");
    try writer.writeAll(":");
    try writeJsonString(writer, secondary);
    try writer.writeAll(",");
    try writeJsonString(writer, "_identity");
    try writer.writeAll(":");
    const identity_value = try std.fmt.allocPrint(allocator, "{s}_{s}", .{ primary, secondary });
    defer allocator.free(identity_value);
    try writeJsonString(writer, identity_value);
    try writer.writeAll(",");
    try writeJsonString(writer, "_identity_ver");
    try writer.writeAll(":");
    try writeJsonString(writer, "1");
    try writer.writeAll("}");
    return try out.toOwnedSlice(allocator);
}

fn appendReuseFieldsAlloc(allocator: std.mem.Allocator, base_json: []const u8, id: []const u8, created_at: []const u8) ![]u8 {
    if (base_json.len < 2 or base_json[base_json.len - 1] != '}') {
        return try allocator.dupe(u8, base_json);
    }

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    try writer.writeAll(base_json[0 .. base_json.len - 1]);
    if (base_json.len > 2) {
        try writer.writeAll(",");
    }
    try writeJsonString(writer, "_id");
    try writer.writeAll(":");
    try writeJsonString(writer, id);
    if (created_at.len > 0) {
        try writer.writeAll(",");
        try writeJsonString(writer, "_created_at");
        try writer.writeAll(":");
        if (isAsciiDigits(created_at)) {
            try writer.writeAll(created_at);
        } else {
            try writeJsonString(writer, created_at);
        }
    }
    try writer.writeAll("}");
    return try out.toOwnedSlice(allocator);
}

fn effectiveFancyssNodeMode(options: Options, node: NormalizedNode) []const u8 {
    const requested = if (options.mode) |m| (if (m.len > 0) m else "7") else "7";
    if (std.mem.eql(u8, requested, "7")) {
        if (std.mem.eql(u8, node.scheme, "naive+https") or std.mem.eql(u8, node.scheme, "naive+quic")) {
            return "2";
        }
        if (std.mem.eql(u8, node.scheme, "ss")) {
            if (node.obfs) |obfs| {
                if (std.mem.eql(u8, obfs, "tls")) return "2";
            }
        }
        if (std.mem.eql(u8, node.scheme, "tuic")) {
            if (options.pkg_type) |pkg| {
                if (stringEqualsIgnoreCase(pkg, "lite")) return "2";
            }
        }
    }
    return requested;
}

fn buildFancyssNodeJsonAlloc(allocator: std.mem.Allocator, node: NormalizedNode, options: Options) !?[]u8 {
    if (options.pkg_type) |pkg_type| {
        if (!std.mem.eql(u8, pkg_type, "full") and
            (std.mem.eql(u8, node.scheme, "tuic") or std.mem.eql(u8, node.scheme, "naive+https") or std.mem.eql(u8, node.scheme, "naive+quic")))
        {
            return null;
        }
    }

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    var first = true;
    const node_mode = effectiveFancyssNodeMode(options, node);
    try writer.writeAll("{");

    if (std.mem.eql(u8, node.scheme, "ss")) {
        const password_b64 = if (node.password) |v| try base64EncodeAlloc(allocator, v) else null;
        defer if (password_b64) |v| allocator.free(v);
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldMaybeString(writer, &first, "method", node.method);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldMaybeString(writer, &first, "password", password_b64);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "ss_obfs", node.obfs orelse "0");
        try jsonFieldMaybeString(writer, &first, "ss_obfs_host", node.obfs_host);
        try jsonFieldString(writer, &first, "type", "0");
    } else if (std.mem.eql(u8, node.scheme, "ssr")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldMaybeString(writer, &first, "method", node.method);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldMaybeString(writer, &first, "password", node.password);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldMaybeString(writer, &first, "rss_obfs", node.obfs);
        try jsonFieldMaybeString(writer, &first, "rss_obfs_param", node.obfs_host);
        try jsonFieldMaybeString(writer, &first, "rss_protocol", node.protocol);
        try jsonFieldMaybeString(writer, &first, "rss_protocol_param", node.protocol_param);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "type", "1");
    } else if (std.mem.eql(u8, node.scheme, "vmess") and !isVmessXrayNode(node)) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const ai = effectiveAllowInsecure(node, options);
        const alpn_h3 = try hasToken(allocator, node.alpn, "h3");
        const alpn_h2 = try hasToken(allocator, node.alpn, "h2");
        const alpn_http = try hasToken(allocator, node.alpn, "http/1.1");
        const network = node.network orelse "tcp";
        const security = node.security orelse "none";
        const host_value = if (std.mem.eql(u8, network, "kcp") or std.mem.eql(u8, network, "grpc")) null else node.host;
        const path_value = node.path;
        const mode_value = try rawUriQueryValueAlloc(allocator, node, "mode");
        defer if (mode_value) |v| allocator.free(v);
        const grpc_mode = if (std.mem.eql(u8, network, "grpc")) (mode_value orelse node.transport_mode orelse "multi") else null;
        const grpc_authority = try rawUriQueryValueAlloc(allocator, node, "authority");
        defer if (grpc_authority) |v| allocator.free(v);
        const headtype = node.protocol;
        const kcp_seed = if (std.mem.eql(u8, network, "kcp")) path_value else null;

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "type", "3");
        try jsonFieldString(writer, &first, "v2ray_alterid", node.protocol_param orelse "0");
        try jsonFieldMaybeString(writer, &first, "v2ray_grpc_mode", grpc_mode);
        try jsonFieldMaybeString(writer, &first, "v2ray_grpc_authority", grpc_authority);
        try jsonFieldMaybeString(writer, &first, "v2ray_headtype_kcp", if (std.mem.eql(u8, network, "kcp")) (headtype orelse "none") else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_headtype_quic", if (std.mem.eql(u8, network, "quic")) (headtype orelse "none") else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_headtype_tcp", if (std.mem.eql(u8, network, "tcp")) (headtype orelse "none") else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_kcp_seed", kcp_seed);
        try jsonFieldString(writer, &first, "v2ray_mux_enable", "0");
        try jsonFieldString(writer, &first, "v2ray_network", network);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_host", host_value);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_path", path_value);
        try jsonFieldString(writer, &first, "v2ray_network_security", security);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_security_ai", if (ai) "1" else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_security_alpn_h3", if (alpn_h3) "1" else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_security_alpn_h2", if (alpn_h2) "1" else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_security_alpn_http", if (alpn_http) "1" else null);
        try jsonFieldMaybeString(writer, &first, "v2ray_network_security_sni", node.sni);
        try jsonFieldString(writer, &first, "v2ray_security", node.method orelse "auto");
        try jsonFieldString(writer, &first, "v2ray_use_json", "0");
        try jsonFieldMaybeString(writer, &first, "v2ray_uuid", node.uuid);
    } else if (std.mem.eql(u8, node.scheme, "vmess") or std.mem.eql(u8, node.scheme, "vless")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const ai = effectiveAllowInsecure(node, options);
        const alpn_h3 = try hasToken(allocator, node.alpn, "h3");
        const alpn_h2 = try hasToken(allocator, node.alpn, "h2");
        const alpn_http = try hasToken(allocator, node.alpn, "http/1.1");
        const network = nonEmptyOr(node.network, "tcp");
        const security = nonEmptyOr(node.security, "none");
        const mode_value = try rawUriQueryValueAlloc(allocator, node, "mode");
        defer if (mode_value) |v| allocator.free(v);
        const authority_value = try rawUriQueryValueAlloc(allocator, node, "authority");
        defer if (authority_value) |v| allocator.free(v);
        const service_name = try rawUriQueryValueAlloc(allocator, node, "serviceName");
        defer if (service_name) |v| allocator.free(v);
        const pcs_value = try rawUriQueryValueAlloc(allocator, node, "pcs");
        defer if (pcs_value) |v| allocator.free(v);
        const vcn_value = try rawUriQueryValueAlloc(allocator, node, "vcn");
        defer if (vcn_value) |v| allocator.free(v);
        const host_value = blk: {
            if (std.mem.eql(u8, network, "kcp") or std.mem.eql(u8, network, "grpc")) break :blk null;
            if (std.mem.eql(u8, network, "h2") and node.host == null) break :blk node.server;
            break :blk node.host;
        };
        const path_value = blk: {
            if (std.mem.eql(u8, network, "grpc") and service_name != null) break :blk service_name;
            break :blk node.path;
        };
        const headtype = node.protocol;
        const alter_id = if (std.mem.eql(u8, node.scheme, "vmess")) try rawUriQueryValueAlloc(allocator, node, "alterId") else null;
        defer if (alter_id) |v| allocator.free(v);
        const effective_alter_id = alter_id orelse (if (std.mem.eql(u8, node.scheme, "vmess")) node.protocol_param else null);
        const x_grpc_mode = if (std.mem.eql(u8, network, "grpc")) (mode_value orelse node.transport_mode orelse "gun") else null;
        const x_xhttp_mode = if (std.mem.eql(u8, network, "xhttp")) (mode_value orelse node.transport_mode) else null;
        const explicit_seed = try rawUriQueryValueAlloc(allocator, node, "seed");
        defer if (explicit_seed) |v| allocator.free(v);
        const kcp_seed = if (std.mem.eql(u8, network, "kcp")) (explicit_seed orelse path_value) else null;
        const encryption = nonEmptyOr(node.method, if (std.mem.eql(u8, node.scheme, "vmess")) "auto" else "none");

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "type", "4");
        try jsonFieldString(writer, &first, "xray_alterid", nonEmptyOr(effective_alter_id, "0"));
        try jsonFieldString(writer, &first, "xray_encryption", encryption);
        try jsonFieldMaybeString(writer, &first, "xray_fingerprint", node.fingerprint);
        try jsonFieldMaybeString(writer, &first, "xray_flow", node.flow);
        try jsonFieldString(writer, &first, "xray_grpc_mode", nonEmptyOr(x_grpc_mode, "gun"));
        try jsonFieldMaybeString(writer, &first, "xray_grpc_authority", authority_value);
        try jsonFieldString(writer, &first, "xray_xhttp_mode", nonEmptyOr(x_xhttp_mode, "auto"));
        const sanitized_xhttp_extra = try sanitizeXhttpExtraForceSecureAlloc(allocator, node.xhttp_extra, options.force_secure);
        defer if (sanitized_xhttp_extra) |v| allocator.free(v);
        try jsonFieldMaybeString(writer, &first, "xray_xhttp_extra", sanitized_xhttp_extra orelse node.xhttp_extra);
        try jsonFieldMaybeString(writer, &first, "xray_fm", node.finalmask);
        try jsonFieldString(writer, &first, "xray_headtype_kcp", if (std.mem.eql(u8, network, "kcp")) nonEmptyOr(headtype, "none") else "none");
        try jsonFieldString(writer, &first, "xray_headtype_quic", if (std.mem.eql(u8, network, "quic")) nonEmptyOr(headtype, "none") else "none");
        try jsonFieldString(writer, &first, "xray_headtype_tcp", if (std.mem.eql(u8, network, "tcp")) nonEmptyOr(headtype, "none") else "none");
        try jsonFieldMaybeString(writer, &first, "xray_kcp_seed", kcp_seed);
        try jsonFieldString(writer, &first, "xray_network", network);
        try jsonFieldMaybeString(writer, &first, "xray_network_host", host_value);
        try jsonFieldMaybeString(writer, &first, "xray_network_path", path_value);
        try jsonFieldString(writer, &first, "xray_network_security", security);
        try jsonFieldMaybeString(writer, &first, "xray_network_security_ai", if (ai) "1" else null);
        try jsonFieldMaybeString(writer, &first, "xray_network_security_alpn_h3", if (alpn_h3) "1" else null);
        try jsonFieldMaybeString(writer, &first, "xray_network_security_alpn_h2", if (alpn_h2) "1" else null);
        try jsonFieldMaybeString(writer, &first, "xray_network_security_alpn_http", if (alpn_http) "1" else null);
        try jsonFieldMaybeString(writer, &first, "xray_network_security_sni", node.sni);
        try jsonFieldMaybeString(writer, &first, "xray_pcs", pcs_value);
        try jsonFieldString(writer, &first, "xray_prot", node.scheme);
        try jsonFieldMaybeString(writer, &first, "xray_vcn", vcn_value);
        try jsonFieldMaybeString(writer, &first, "xray_publickey", node.public_key);
        try jsonFieldMaybeString(writer, &first, "xray_shortid", node.short_id);
        try jsonFieldString(writer, &first, "xray_show", "0");
        try jsonFieldMaybeString(writer, &first, "xray_spiderx", node.spider_x);
        try jsonFieldMaybeString(writer, &first, "xray_uuid", node.uuid);
    } else if (std.mem.eql(u8, node.scheme, "trojan")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const ai = effectiveAllowInsecure(node, options);
        const alpn_h3 = try hasToken(allocator, node.alpn, "h3");
        const alpn_h2 = try hasToken(allocator, node.alpn, "h2");
        const alpn_http = try hasToken(allocator, node.alpn, "http/1.1");
        const pcs_value = try rawUriQueryValueAlloc(allocator, node, "pcs");
        defer if (pcs_value) |v| allocator.free(v);
        const vcn_value = try rawUriQueryValueAlloc(allocator, node, "vcn");
        defer if (vcn_value) |v| allocator.free(v);
        const tfo_value = try rawUriQueryValueAlloc(allocator, node, "tfo");
        defer if (tfo_value) |v| allocator.free(v);
        const effective_tfo = if (tfo_value) |v|
            v
        else if (node.tfo != null)
            (if (node.tfo.?) @as([]const u8, "1") else @as([]const u8, "0"))
        else
            null;
        const plugin_value = try rawUriQueryValueAlloc(allocator, node, "plugin");
        defer if (plugin_value) |v| allocator.free(v);
        const type_value = try rawUriQueryValueAlloc(allocator, node, "type");
        defer if (type_value) |v| allocator.free(v);
        const host_value = try rawUriQueryValueAlloc(allocator, node, "host");
        defer if (host_value) |v| allocator.free(v);
        const path_value = try rawUriQueryValueAlloc(allocator, node, "path");
        defer if (path_value) |v| allocator.free(v);
        const effective_type = if (type_value) |v| v else node.network;
        const effective_host = if (host_value) |v| v else node.host;
        const effective_path = if (path_value) |v| v else node.path;
        var trojan_plugin: ?[]const u8 = null;
        var trojan_obfs: ?[]const u8 = null;
        var trojan_obfshost: ?[]const u8 = null;
        var trojan_obfsuri: ?[]const u8 = null;
        if (plugin_value) |plugin_raw| {
            trojan_plugin = plugin_raw;
            if (extractPluginField(allocator, plugin_raw, "obfs")) |v| trojan_obfs = v;
            if (extractPluginField(allocator, plugin_raw, "obfs-host")) |v| trojan_obfshost = v;
            if (extractPluginField(allocator, plugin_raw, "obfs-uri")) |v| trojan_obfsuri = v;
        } else if (effective_type) |tv| {
            if (std.mem.eql(u8, tv, "ws")) {
                trojan_plugin = "obfs-local";
                trojan_obfs = "websocket";
                trojan_obfshost = effective_host;
                trojan_obfsuri = effective_path;
            }
        }

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "type", "5");
        try jsonFieldMaybeString(writer, &first, "trojan_ai", if (ai) "1" else null);
        try jsonFieldMaybeString(writer, &first, "trojan_alpn_h3", if (alpn_h3) "1" else null);
        try jsonFieldMaybeString(writer, &first, "trojan_alpn_h2", if (alpn_h2) "1" else null);
        try jsonFieldMaybeString(writer, &first, "trojan_alpn_http", if (alpn_http) "1" else null);
        try jsonFieldMaybeString(writer, &first, "trojan_pcs", pcs_value);
        try jsonFieldMaybeString(writer, &first, "trojan_sni", node.sni);
        try jsonFieldMaybeString(writer, &first, "trojan_tfo", effective_tfo);
        try jsonFieldMaybeString(writer, &first, "trojan_uuid", node.password);
        try jsonFieldMaybeString(writer, &first, "trojan_vcn", vcn_value);
        try jsonFieldMaybeString(writer, &first, "trojan_plugin", trojan_plugin);
        try jsonFieldMaybeString(writer, &first, "trojan_obfs", trojan_obfs);
        try jsonFieldMaybeString(writer, &first, "trojan_obfshost", trojan_obfshost);
        try jsonFieldMaybeString(writer, &first, "trojan_obfsuri", trojan_obfsuri);
    } else if (std.mem.eql(u8, node.scheme, "naive+https") or std.mem.eql(u8, node.scheme, "naive+quic")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const password_b64 = if (node.password) |v| try base64EncodeAlloc(allocator, v) else null;
        defer if (password_b64) |v| allocator.free(v);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldString(writer, &first, "type", "6");
        try jsonFieldMaybeString(writer, &first, "naive_prot", node.protocol);
        try jsonFieldString(writer, &first, "naive_server", node.server);
        try jsonFieldPort(writer, &first, "naive_port", node.port);
        try jsonFieldMaybeString(writer, &first, "naive_user", node.username);
        try jsonFieldMaybeString(writer, &first, "naive_pass", password_b64);
    } else if (std.mem.eql(u8, node.scheme, "tuic")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const tuic_json_b64 = try buildTuicJsonBase64Alloc(allocator, node, options);
        defer allocator.free(tuic_json_b64);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldMaybeString(writer, &first, "tuic_json", tuic_json_b64);
        try jsonFieldString(writer, &first, "type", "7");
    } else if (std.mem.eql(u8, node.scheme, "hy2") or std.mem.eql(u8, node.scheme, "hysteria2")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const hy2_ctx = effectiveHy2Context(options);
        const ai = effectiveAllowInsecure(node, options);
        const vcn_value = try rawUriQueryValueAlloc(allocator, node, "vcn");
        defer if (vcn_value) |v| allocator.free(v);
        const tfo_value = try rawUriQueryValueAlloc(allocator, node, "tfo");
        defer if (tfo_value) |v| allocator.free(v);
        const effective_tfo = if (tfo_value) |v|
            v
        else if (node.tfo != null)
            (if (node.tfo.?) @as([]const u8, "1") else @as([]const u8, "0"))
        else
            null;

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldString(writer, &first, "type", "8");
        try jsonFieldString(writer, &first, "hy2_server", node.server);
        if (node.hy2_ports) |ports| {
            try jsonFieldString(writer, &first, "hy2_port", ports);
        } else try jsonFieldPort(writer, &first, "hy2_port", node.port);
        if (node.hy2_hop_interval) |interval| {
            var buf: [10]u8 = undefined;
            try jsonFieldString(writer, &first, "hy2_hop_interval", try std.fmt.bufPrint(&buf, "{d}", .{interval}));
        }
        try jsonFieldMaybeString(writer, &first, "hy2_pass", node.password);
        try jsonFieldMaybeString(writer, &first, "hy2_ai", if (ai) "1" else null);
        try jsonFieldMaybeString(writer, &first, "hy2_pcs", node.public_key);
        try jsonFieldMaybeString(writer, &first, "hy2_sni", node.sni);

        try jsonFieldMaybeString(writer, &first, "hy2_vcn", vcn_value);
        try jsonFieldString(writer, &first, "hy2_obfs", hy2ObfsValue(node.obfs));
        try jsonFieldMaybeString(writer, &first, "hy2_obfs_pass", node.obfs_password);
        try jsonFieldMaybeString(writer, &first, "hy2_up", hy2_ctx.up);
        try jsonFieldMaybeString(writer, &first, "hy2_dl", hy2_ctx.dl);
        try jsonFieldMaybeString(writer, &first, "hy2_cg", hy2_ctx.cg);
        try jsonFieldMaybeString(writer, &first, "hy2_tfo", resolveHy2Tfo(hy2_ctx.tfo_switch, effective_tfo));
    } else if (std.mem.eql(u8, node.scheme, "anytls")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const ai = effectiveAllowInsecure(node, options);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldString(writer, &first, "type", "9");
        try jsonFieldString(writer, &first, "anytls_server", node.server);
        try jsonFieldPort(writer, &first, "anytls_port", node.port);
        try jsonFieldMaybeString(writer, &first, "anytls_pass", node.password);
        try jsonFieldMaybeString(writer, &first, "anytls_sni", node.sni);
        try jsonFieldMaybeString(writer, &first, "anytls_pcs", node.public_key);
        try jsonFieldMaybeString(writer, &first, "anytls_ai", if (ai) "1" else null);
        if (node.anytls_options) |extra| {
            inline for (anytls_option_specs) |opt| {
                if (@field(extra, opt.field)) |n| {
                    var buf: [16]u8 = undefined;
                    try jsonFieldString(writer, &first, "anytls_" ++ opt.field, try std.fmt.bufPrint(&buf, "{d}", .{n}));
                }
            }
        }
    } else if (std.mem.eql(u8, node.scheme, "socks5") or std.mem.eql(u8, node.scheme, "socks")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const socks_json_b64 = try buildSocks5JsonBase64Alloc(allocator, node, options);
        defer allocator.free(socks_json_b64);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldString(writer, &first, "type", "4");
        try jsonFieldString(writer, &first, "xray_prot", "socks");
        try jsonFieldString(writer, &first, "xray_use_json", "1");
        try jsonFieldString(writer, &first, "xray_json", socks_json_b64);
    } else if (std.mem.eql(u8, node.scheme, "wireguard") or std.mem.eql(u8, node.scheme, "wg")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);
        const wg_json_b64 = try buildWireGuardJsonBase64Alloc(allocator, node);
        defer allocator.free(wg_json_b64);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldPort(writer, &first, "port", node.port);
        try jsonFieldString(writer, &first, "server", node.server);
        try jsonFieldString(writer, &first, "type", "4");
        try jsonFieldString(writer, &first, "xray_json", wg_json_b64);
        try jsonFieldString(writer, &first, "xray_prot", "wireguard");
        try jsonFieldString(writer, &first, "xray_use_json", "1");
    } else if (std.mem.eql(u8, node.scheme, "mieru") or std.mem.eql(u8, node.scheme, "mierus")) {
        const group_hash = try makeGroupHashAlloc(allocator, node, options);
        defer if (group_hash) |v| allocator.free(v);

        try jsonFieldMaybeString(writer, &first, "group", group_hash);
        try jsonFieldString(writer, &first, "mode", node_mode);
        try jsonFieldString(writer, &first, "name", node.name);
        try jsonFieldString(writer, &first, "type", "11");
        try jsonFieldString(writer, &first, "mieru_server", node.server);
        if (node.mieru_port_range) |pr| {
            try jsonFieldString(writer, &first, "mieru_port", pr);
        } else {
            try jsonFieldPort(writer, &first, "mieru_port", node.port);
        }
        try jsonFieldString(writer, &first, "mieru_transport", node.mieru_transport orelse "TCP");
        try jsonFieldMaybeString(writer, &first, "mieru_user", node.username);
        try jsonFieldMaybeString(writer, &first, "mieru_pass", node.password);
        try jsonFieldString(writer, &first, "mieru_mux", node.mieru_mux orelse "MULTIPLEXING_LOW");
        try jsonFieldString(writer, &first, "mieru_handshake", node.mieru_handshake orelse "HANDSHAKE_STANDARD");
        if (node.mieru_mtu) |mtu| {
            var mtu_buf: [10]u8 = undefined;
            try jsonFieldString(writer, &first, "mieru_mtu", try std.fmt.bufPrint(&mtu_buf, "{d}", .{mtu}));
        }
        try jsonFieldMaybeString(writer, &first, "mieru_tp", node.mieru_tp);
    } else {
        return null;
    }

    try writer.writeAll("}");
    return try appendIdentityFieldsAlloc(allocator, out.items, node, options);
}

fn jsonFieldSeparator(writer: anytype, first: *bool) !void {
    if (first.*) {
        first.* = false;
    } else {
        try writer.writeAll(",");
    }
}

fn jsonFieldString(writer: anytype, first: *bool, key: []const u8, value: []const u8) !void {
    try jsonFieldSeparator(writer, first);
    try writeJsonString(writer, key);
    try writer.writeAll(":");
    try writeJsonString(writer, value);
}

fn nonEmptyOr(value: ?[]const u8, fallback: []const u8) []const u8 {
    const text = value orelse return fallback;
    return if (text.len > 0) text else fallback;
}

fn jsonFieldMaybeString(writer: anytype, first: *bool, key: []const u8, value: ?[]const u8) !void {
    if (value) |v| {
        if (v.len == 0) return;
        try jsonFieldString(writer, first, key, v);
    }
}

fn jsonFieldOptionalBool(writer: anytype, first: *bool, key: []const u8, value: ?bool) !void {
    if (value) |enabled| {
        try jsonFieldSeparator(writer, first);
        try writeJsonString(writer, key);
        try writer.writeAll(if (enabled) ":true" else ":false");
    }
}

fn jsonFieldPort(writer: anytype, first: *bool, key: []const u8, port: u16) !void {
    var buf: [16]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "{d}", .{port});
    try jsonFieldString(writer, first, key, text);
}

const Hy2Context = struct {
    up: ?[]const u8,
    dl: ?[]const u8,
    tfo_switch: []const u8,
    cg: []const u8,
};

fn effectiveHy2Context(options: Options) Hy2Context {
    var up = options.hy2_up;
    var dl = options.hy2_dl;
    if (up == null and dl != null) dl = null;
    if (up != null and dl == null) up = null;
    return .{
        .up = up,
        .dl = dl,
        .tfo_switch = options.hy2_tfo_switch orelse "2",
        .cg = if (up == null and dl == null) "bbr" else (options.hy2_cg_opt orelse "bbr"),
    };
}

fn hy2ObfsValue(obfs: ?[]const u8) []const u8 {
    if (obfs) |value| {
        if (std.mem.eql(u8, value, "salamander")) return "1";
        if (std.mem.eql(u8, value, "none")) return "0";
        return value;
    }
    return "0";
}

fn resolveHy2Tfo(tfo_switch: []const u8, raw_tfo: ?[]const u8) ?[]const u8 {
    if (std.mem.eql(u8, tfo_switch, "1")) return "1";
    if (std.mem.eql(u8, tfo_switch, "0")) return "0";
    return raw_tfo;
}

fn isAsciiDigits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

fn stripAllowInsecureInValue(value: *std.json.Value) void {
    switch (value.*) {
        .object => |*obj| {
            _ = obj.swapRemove("allowInsecure");
            _ = obj.swapRemove("allow_insecure");
            _ = obj.swapRemove("insecure");
            var it = obj.iterator();
            while (it.next()) |entry| {
                stripAllowInsecureInValue(entry.value_ptr);
            }
        },
        .array => |*arr| {
            for (arr.items) |*item| {
                stripAllowInsecureInValue(item);
            }
        },
        else => {},
    }
}

fn sanitizeXhttpExtraForceSecureAlloc(allocator: std.mem.Allocator, raw_opt: ?[]const u8, force_secure: bool) !?[]u8 {
    const raw = raw_opt orelse return null;
    if (!force_secure or raw.len == 0) return null;
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return null;
    defer parsed.deinit();
    stripAllowInsecureInValue(&parsed.value);
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    try out.writer(allocator).print("{f}", .{std.json.fmt(parsed.value, .{})});
    return try out.toOwnedSlice(allocator);
}

fn effectiveAllowInsecure(node: NormalizedNode, options: Options) bool {
    if (options.force_secure) return false;
    if (std.mem.eql(u8, node.scheme, "anytls") or std.mem.eql(u8, node.scheme, "tuic")) {
        return options.sub_ai_force or (node.allow_insecure orelse false);
    }
    return node.allow_insecure orelse false;
}

fn isVmessPlainUri(node: NormalizedNode) bool {
    const raw = node.raw_uri orelse return false;
    const body = requireBody(raw, "vmess") catch return false;
    return std.mem.indexOfScalar(u8, body, '@') != null or std.mem.indexOfScalar(u8, body, '?') != null;
}

fn isVmessXrayNode(node: NormalizedNode) bool {
    if (isVmessPlainUri(node)) return true;
    if (node.network) |net| {
        if (std.mem.eql(u8, net, "xhttp")) return true;
    }
    if (node.fingerprint != null) return true;
    return false;
}

fn rawUriQueryValueAlloc(allocator: std.mem.Allocator, node: NormalizedNode, key: []const u8) !?[]u8 {
    const raw = node.raw_uri orelse return null;
    const scheme = detectScheme(raw) orelse return null;
    const body = try requireBody(raw, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    return queryValueAlloc(allocator, query_main.query, key);
}

fn makeGroupHashAlloc(allocator: std.mem.Allocator, node: NormalizedNode, options: Options) !?[]u8 {
    const source_tag = options.source_tag orelse return null;
    var normalized: ?[]u8 = null;
    if (std.mem.eql(u8, node.scheme, "ss")) {
        normalized = try extractNormalizedGroupFromSsRawAlloc(allocator, node);
    } else if (std.mem.eql(u8, node.scheme, "ssr")) {
        normalized = try extractNormalizedGroupFromSsrRawAlloc(allocator, node);
    }
    if (normalized == null and options.group != null) {
        normalized = try normalizeOptionalGroupAlloc(allocator, options.group.?, false);
    }
    const group_text = normalized orelse return null;
    defer allocator.free(group_text);
    return try std.fmt.allocPrint(allocator, "{s}_{s}", .{ group_text, source_tag });
}

fn extractNormalizedGroupFromSsRawAlloc(allocator: std.mem.Allocator, node: NormalizedNode) !?[]u8 {
    const raw = node.raw_uri orelse return null;
    const body = try requireBody(raw, "ss");
    const without_frag = splitFragment(body).before;
    const query = splitSsQuery(without_frag).query;
    const raw_group = try queryValueAlloc(allocator, query, "group") orelse return null;
    defer allocator.free(raw_group);
    return try normalizeOptionalGroupAlloc(allocator, raw_group, true);
}

fn extractNormalizedGroupFromSsrRawAlloc(allocator: std.mem.Allocator, node: NormalizedNode) !?[]u8 {
    const raw = node.raw_uri orelse return null;
    const body = try requireBody(raw, "ssr");
    const decoded = try decodeBase64SmartAlloc(allocator, body);
    defer allocator.free(decoded);
    const slash = std.mem.indexOf(u8, decoded, "/?") orelse return null;
    const query = decoded[slash + 2 ..];
    const raw_group = try decodeOptionalB64QueryValue(allocator, query, "group") orelse return null;
    defer allocator.free(raw_group);
    return try normalizeOptionalGroupAlloc(allocator, raw_group, false);
}

fn normalizeOptionalGroupAlloc(allocator: std.mem.Allocator, value: []const u8, decode_b64: bool) !?[]u8 {
    var raw_value: []const u8 = value;
    var decoded: ?[]u8 = null;
    defer if (decoded) |buf| allocator.free(buf);

    if (decode_b64) {
        decoded = decodeBase64SmartAlloc(allocator, value) catch null;
        if (decoded == null) return null;
        raw_value = decoded.?;
    }

    const trimmed = std.mem.trim(u8, raw_value, " \t\r\n");
    if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "null") or std.mem.eql(u8, trimmed, "_")) return null;
    if (std.mem.lastIndexOfScalar(u8, trimmed, '_')) |idx| {
        if (idx > 0) {
            const prefix = trimmed[0..idx];
            if (prefix.len == 0 or std.mem.eql(u8, prefix, "null") or std.mem.eql(u8, prefix, "_")) return null;
            return try allocator.dupe(u8, prefix);
        }
    }
    return try allocator.dupe(u8, trimmed);
}

fn base64EncodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const size = std.base64.standard.Encoder.calcSize(input.len);
    const out = try allocator.alloc(u8, size);
    _ = std.base64.standard.Encoder.encode(out, input);
    return out;
}

fn hasToken(allocator: std.mem.Allocator, value: ?[]const u8, token: []const u8) !bool {
    const text = value orelse return false;
    const lowered = try asciiLowerAlloc(allocator, text);
    defer allocator.free(lowered);
    var parts = std.mem.splitScalar(u8, lowered, ',');
    while (parts.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (std.mem.eql(u8, part, token)) return true;
    }
    return false;
}

fn buildSocks5JsonBase64Alloc(allocator: std.mem.Allocator, node: NormalizedNode, options: Options) ![]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);

    try writer.writeAll("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":");
    try writeJsonString(writer, node.server);
    try writer.print(",\"port\":{d}", .{node.port});
    const has_user = node.username != null and node.username.?.len > 0;
    const has_pass = node.password != null and node.password.?.len > 0;
    if (has_user or has_pass) {
        try writer.writeAll(",\"users\":[{\"user\":");
        try writeJsonString(writer, node.username orelse "");
        try writer.writeAll(",\"pass\":");
        try writeJsonString(writer, node.password orelse "");
        try writer.writeAll("}]");
    }
    try writer.writeAll("}]}}");
    if (node.security) |sec| {
        if (stringEqualsIgnoreCase(sec, "tls")) {
            try writer.writeAll(",\"streamSettings\":{\"security\":\"tls\"");
            const has_sni = node.sni != null and node.sni.?.len > 0;
            const ai = effectiveAllowInsecure(node, options);
            if (has_sni or ai) {
                try writer.writeAll(",\"tlsSettings\":{");
                var tfirst = true;
                if (has_sni) try jsonFieldString(writer, &tfirst, "serverName", node.sni.?);
                if (ai) try jsonFieldOptionalBool(writer, &tfirst, "allowInsecure", true);
                try writer.writeAll("}");
            }
            try writer.writeAll("}");
        }
    }
    try writer.writeAll("]}");

    return try base64EncodeAlloc(allocator, out.items);
}

fn writeJsonStringArrayFromCsv(writer: anytype, csv: []const u8) !usize {
    try writer.writeByte('[');
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const item = std.mem.trim(u8, raw, " \t\r\n");
        if (item.len == 0) continue;
        if (count > 0) try writer.writeByte(',');
        try writeJsonString(writer, item);
        count += 1;
    }
    try writer.writeByte(']');
    return count;
}

fn buildWireGuardJsonBase64Alloc(allocator: std.mem.Allocator, node: NormalizedNode) ![]u8 {
    const secret_key = node.wg_secret_key orelse return error.InvalidUri;
    const public_key = node.wg_public_key orelse return error.InvalidUri;
    if (secret_key.len == 0 or public_key.len == 0) return error.InvalidUri;

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);

    try writer.writeAll("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":");
    try writeJsonString(writer, secret_key);

    try writer.writeAll(",\"address\":");
    const addr_csv = if (node.wg_address) |v| (if (v.len > 0) v else "10.0.0.2/32") else "10.0.0.2/32";
    _ = try writeJsonStringArrayFromCsv(writer, addr_csv);

    try writer.writeAll(",\"peers\":[{\"publicKey\":");
    try writeJsonString(writer, public_key);
    if (node.wg_preshared_key) |psk| {
        if (psk.len > 0) {
            try writer.writeAll(",\"preSharedKey\":");
            try writeJsonString(writer, psk);
        }
    }
    const ep_text = try formatHostPortAlloc(allocator, node.server, node.port);
    defer allocator.free(ep_text);
    try writer.writeAll(",\"endpoint\":");
    try writeJsonString(writer, ep_text);
    if (node.wg_allowed_ips) |aips| {
        if (aips.len > 0) {
            try writer.writeAll(",\"allowedIPs\":");
            _ = try writeJsonStringArrayFromCsv(writer, aips);
        }
    }
    if (node.wg_keepalive) |ka| {
        if (ka > 0) {
            try writer.print(",\"keepAlive\":{d}", .{ka});
        }
    }
    try writer.writeAll("}]");

    if (node.wg_mtu) |mtu| {
        try writer.print(",\"mtu\":{d}", .{mtu});
    }
    if (node.wg_reserved) |res_csv| {
        if (res_csv.len > 0) {
            try writer.writeAll(",\"reserved\":[");
            try writer.writeAll(res_csv);
            try writer.writeByte(']');
        }
    }
    if (node.wg_remote_dns) |dns_csv| {
        if (dns_csv.len > 0) {
            try writer.writeAll(",\"remoteDNS\":");
            _ = try writeJsonStringArrayFromCsv(writer, dns_csv);
        }
    }
    try writer.writeAll(",\"noKernelTun\":true}");
    if (node.finalmask) |fm| {
        if (fm.len > 0) {
            try writer.writeAll(",\"streamSettings\":{\"finalmask\":");
            try writer.writeAll(fm);
            try writer.writeByte('}');
        }
    }
    try writer.writeAll("}]}");

    return try base64EncodeAlloc(allocator, out.items);
}

fn buildTuicJsonBase64Alloc(allocator: std.mem.Allocator, node: NormalizedNode, options: Options) ![]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);

    try writer.writeAll("{\"relay\":{");
    var first = true;
    const server_text = try formatHostPortAlloc(allocator, node.server, node.port);
    defer allocator.free(server_text);
    try jsonFieldString(writer, &first, "server", server_text);
    try jsonFieldMaybeString(writer, &first, "uuid", node.uuid);
    try jsonFieldMaybeString(writer, &first, "password", node.password);
    try jsonFieldMaybeString(writer, &first, "ip", node.host);
    try jsonFieldMaybeString(writer, &first, "sni", node.sni);
    if (node.alpn) |alpn_value| {
        const alpn_json = try splitCsvToJsonArrayAlloc(allocator, alpn_value);
        defer allocator.free(alpn_json);
        try jsonFieldSeparator(writer, &first);
        try writeJsonString(writer, "alpn");
        try writer.writeAll(":");
        try writer.writeAll(alpn_json);
    }
    try jsonFieldMaybeString(writer, &first, "congestion_control", node.congestion_control);
    try jsonFieldMaybeString(writer, &first, "udp_relay_mode", node.udp_relay_mode);
    try jsonFieldOptionalBool(writer, &first, "disable_sni", node.disable_sni);
    try jsonFieldOptionalBool(writer, &first, "zero_rtt_handshake", node.zero_rtt_handshake);
    const tuic_skip_cert_verify: ?bool = if (options.force_secure)
        false
    else if (options.sub_ai_force)
        true
    else
        node.allow_insecure;
    try jsonFieldOptionalBool(writer, &first, "skip_cert_verify", tuic_skip_cert_verify);
    try writer.writeAll("}}");

    return try base64EncodeAlloc(allocator, out.items);
}

fn splitCsvToJsonArrayAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const writer = out.writer(allocator);
    try writer.writeAll("[");
    var first = true;
    var parts = std.mem.splitScalar(u8, input, ',');
    while (parts.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) continue;
        if (first) {
            first = false;
        } else {
            try writer.writeAll(",");
        }
        try writeJsonString(writer, part);
    }
    try writer.writeAll("]");
    return try out.toOwnedSlice(allocator);
}

fn formatHostPortAlloc(allocator: std.mem.Allocator, host: []const u8, port: u16) ![]u8 {
    if (std.mem.indexOfScalar(u8, host, ':') != null and host[0] != '[') {
        return try std.fmt.allocPrint(allocator, "[{s}]:{d}", .{ host, port });
    }
    return try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
}

fn readStreamCompatAlloc(allocator: std.mem.Allocator, file: std.fs.File, max_bytes: usize) ![]u8 {
    var list = std.ArrayList(u8){};
    defer list.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try file.read(&buf);
        if (n == 0) break;
        if (list.items.len + n > max_bytes) return error.FileTooBig;
        try list.appendSlice(allocator, buf[0..n]);
    }

    return try list.toOwnedSlice(allocator);
}

fn readInput(allocator: std.mem.Allocator, input_path: ?[]const u8) ![]u8 {
    if (input_path) |path| {
        const file = try std.fs.cwd().openFile(path, .{});
        defer file.close();
        return try readStreamCompatAlloc(allocator, file, max_input_size);
    }
    return try readStreamCompatAlloc(allocator, std.fs.File.stdin(), max_input_size);
}

fn detectContentInfo(allocator: std.mem.Allocator, raw: []const u8) !ContentInfo {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const normalized = trimBom(trimmed);
    if (normalized.len == 0) {
        return .{ .kind = .empty, .content = try allocator.dupe(u8, normalized) };
    }
    if (normalized.len >= 2 and normalized[0] == 0x1f and normalized[1] == 0x8b) {
        return .{ .kind = .gzip, .content = try allocator.dupe(u8, normalized) };
    }
    if (looksLikeHtml(normalized)) {
        return .{
            .kind = detectHtmlKind(normalized),
            .content = try allocator.dupe(u8, normalized),
        };
    }
    if (looksLikeClashYaml(normalized)) {
        return .{ .kind = .clash_yaml, .content = try allocator.dupe(u8, normalized) };
    }
    if (looksLikeWireGuardConf(normalized)) {
        return .{ .kind = .wireguard_conf, .content = try allocator.dupe(u8, normalized) };
    }
    if (looksLikeSsepEnvelope(allocator, normalized)) {
        return .{ .kind = .ssep_envelope, .content = try allocator.dupe(u8, normalized) };
    }
    if (looksLikeUriLines(normalized)) {
        return .{ .kind = .uri_lines, .content = try allocator.dupe(u8, normalized) };
    }
    if (looksLikeJson(normalized)) {
        return .{
            .kind = if (looksLikeJsonError(allocator, normalized)) .json_error else .json,
            .content = try allocator.dupe(u8, normalized),
        };
    }
    if (looksLikeTextError(normalized)) {
        return .{ .kind = .text_error, .content = try allocator.dupe(u8, normalized) };
    }

    if (try maybeDecodeBase64Text(allocator, normalized)) |decoded| {
        const decoded_trimmed = trimBom(std.mem.trim(u8, decoded, " \t\r\n"));
        if (decoded_trimmed.len == 0) {
            allocator.free(decoded);
            return .{ .kind = .empty, .content = try allocator.dupe(u8, normalized) };
        }
        if (looksLikeUriLines(decoded_trimmed)) {
            return .{ .kind = .base64_uri_lines, .content = decoded };
        }
        if (looksLikeClashYaml(decoded_trimmed)) {
            allocator.free(decoded);
            return .{ .kind = .clash_yaml, .content = try allocator.dupe(u8, normalized) };
        }
        if (looksLikeWireGuardConf(decoded_trimmed)) {
            return .{ .kind = .wireguard_conf, .content = decoded };
        }
        if (looksLikeJson(decoded_trimmed)) {
            const kind: InputKind = if (looksLikeJsonError(allocator, decoded_trimmed)) .json_error else .json;
            allocator.free(decoded);
            return .{ .kind = kind, .content = try allocator.dupe(u8, normalized) };
        }
        if (looksLikeHtml(decoded_trimmed)) {
            const kind: InputKind = detectHtmlKind(decoded_trimmed);
            allocator.free(decoded);
            return .{ .kind = kind, .content = try allocator.dupe(u8, normalized) };
        }
        if (looksLikeTextError(decoded_trimmed)) {
            allocator.free(decoded);
            return .{ .kind = .text_error, .content = try allocator.dupe(u8, normalized) };
        }
        allocator.free(decoded);
    }

    return .{ .kind = .unknown, .content = try allocator.dupe(u8, normalized) };
}

fn parseSubscription(allocator: std.mem.Allocator, raw: []const u8, options: Options) !ParseResult {
    var result = ParseResult.init(allocator);
    errdefer result.deinit(allocator);

    const info = try detectContentInfo(allocator, raw);
    defer if (info.content.ptr != raw.ptr) allocator.free(info.content);
    result.kind = info.kind;

    switch (info.kind) {
        .uri_lines, .base64_uri_lines, .clash_yaml, .wireguard_conf => {},
        else => return error.UnsupportedInputKind,
    }

    switch (info.kind) {
        .clash_yaml => try parseClashYamlIntoResult(allocator, info.content, options, &result),
        .wireguard_conf => try parseWireGuardConfIntoResult(allocator, info.content, options, &result),
        else => {
            // Keep physical line numbers, including empty lines and CRLF, in diagnostics.
            var rest = if (info.kind == .uri_lines) raw else info.content;
            var line_number: usize = 0;
            while (rest.len != 0) {
                line_number += 1;
                const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
                const line = trimLineNoise(rest[0..end]);
                rest = rest[end..];
                if (std.mem.startsWith(u8, rest, "\r")) rest = rest[1..];
                if (std.mem.startsWith(u8, rest, "\n")) rest = rest[1..];
                if (line.len == 0) continue;
                result.total_lines += 1;
                if (line[0] == '#') {
                    result.ignored_lines += 1;
                    continue;
                }
                if (detectScheme(line) != null) {
                    result.uri_lines += 1;
                }

                if (xdriveSkip(line, line_number)) |notice| {
                    try result.xdrive_skips.append(allocator, notice);
                    if (notice.missing.count() != 0) result.invalid_lines += 1 else result.ignored_lines += 1;
                    continue;
                }

                if (detectScheme(line)) |line_scheme| {
                    if (std.ascii.eqlIgnoreCase(line_scheme, "mierus") or std.ascii.eqlIgnoreCase(line_scheme, "mieru")) {
                        var multi = std.ArrayList(NormalizedNode){};
                        defer {
                            for (multi.items) |*n| n.deinit(allocator);
                            multi.deinit(allocator);
                        }
                        parseMieruMulti(allocator, line_scheme, line, options, &multi) catch |err| switch (err) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => {
                                result.invalid_lines += 1;
                                result.recordInvalidNotice(allocator, line_number, line, err);
                                continue;
                            },
                        };
                        while (multi.items.len > 0) {
                            const owned = multi.orderedRemove(0);
                            try result.addOwnedNode(allocator, owned);
                        }
                        continue;
                    }
                }

                const node = parseLine(allocator, line, options) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.UnsupportedScheme => {
                        result.ignored_lines += 1;
                        continue;
                    },
                    else => {
                        result.invalid_lines += 1;
                        result.recordInvalidNotice(allocator, line_number, line, err);
                        continue;
                    },
                };

                try result.addOwnedNode(allocator, node);
            }
        },
    }

    return result;
}

const ClashSection = enum {
    root,
    plugin_opts,
    ws_opts,
    ws_headers,
    grpc_opts,
    h2_opts,
    h2_host_list,
    http_opts,
    http_path_list,
    http_headers,
    http_host_list,
    xhttp_opts,
    xhttp_headers,
    xhttp_reuse,
    xhttp_download,
    xhttp_download_headers,
    xhttp_download_reality_opts,
    xhttp_download_alpn_list,
    xhttp_download_reuse,
    reality_opts,
    alpn_list,
    ss_opts,
    wg_reserved_list,
    wg_dns_list,
    wg_allowed_ips_list,
    wg_peers_list,
    wg_peer_reserved_list,
    wg_peer_allowed_ips_list,
    ignored,
};

const ClashSectionFrame = struct {
    section: ClashSection,
    indent: usize,
};

const ClashHostEntry = struct {
    key: []u8,
    value: []u8,

    fn deinit(self: *ClashHostEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

fn isClashHostIpLiteral(host: []const u8) bool {
    if (host.len == 0) return false;
    if (std.mem.indexOfScalar(u8, host, ':') != null) return true;
    var dots: usize = 0;
    var part_len: usize = 0;
    var part_val: u16 = 0;
    for (host) |ch| {
        if (ch == '.') {
            if (part_len == 0 or part_val > 255) return false;
            dots += 1;
            part_len = 0;
            part_val = 0;
        } else if (ch >= '0' and ch <= '9') {
            part_len += 1;
            if (part_len > 3) return false;
            part_val = part_val * 10 + (ch - '0');
        } else {
            return false;
        }
    }
    return dots == 3 and part_len > 0 and part_val <= 255;
}

fn isValidClashHostKey(key: []const u8) bool {
    if (key.len == 0) return false;
    if (key[0] == '.' or key[key.len - 1] == '.' or key[0] == '-' or key[key.len - 1] == '-') return false;
    if (std.mem.indexOfScalar(u8, key, '.') == null) return false;
    for (key) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '.' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

fn isValidClashHostTarget(raw: []const u8) bool {
    const target = std.mem.trim(u8, raw, " \t[]");
    if (target.len == 0) return false;
    if (std.mem.eql(u8, target, "0.0.0.0") or
        std.mem.eql(u8, target, "127.0.0.1") or
        std.mem.eql(u8, target, "::") or
        std.mem.eql(u8, target, "::1") or
        stringEqualsIgnoreCase(target, "localhost"))
    {
        return false;
    }
    if (std.mem.indexOfAny(u8, target, " \t\r\n/*?+{}@") != null) return false;
    if (isClashHostIpLiteral(target)) {
        // Basic sanity check for IPv4 or IPv6 literal
        for (target) |ch| {
            const ok = (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F') or ch == '.' or ch == ':';
            if (!ok) return false;
        }
        return true;
    }
    return isValidClashHostKey(target);
}

fn extractFirstValidClashHostFromInlineListAlloc(allocator: std.mem.Allocator, raw_list: []const u8) !?[]u8 {
    const inner = std.mem.trim(u8, raw_list[1 .. raw_list.len - 1], " \t");
    if (inner.len == 0) return null;
    var first_any: ?[]u8 = null;
    errdefer if (first_any) |v| allocator.free(v);

    var parts = std.mem.splitScalar(u8, inner, ',');
    while (parts.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len == 0) continue;
        const unquoted = try yamlUnquoteAlloc(allocator, trimmed);
        const clean = std.mem.trim(u8, unquoted, " \t[]");
        if (!isValidClashHostTarget(clean)) {
            allocator.free(unquoted);
            continue;
        }
        const owned = try allocator.dupe(u8, clean);
        allocator.free(unquoted);
        // Prefer IPv4 / domain over IPv6 when multiple targets are listed.
        if (std.mem.indexOfScalar(u8, owned, ':') == null) {
            if (first_any) |v| allocator.free(v);
            return owned;
        }
        if (first_any == null) {
            first_any = owned;
        } else {
            allocator.free(owned);
        }
    }
    return first_any;
}

fn clashYamlUseHostsEnabled(lines: []const []const u8) bool {
    var in_dns = false;
    var dns_indent: usize = 0;
    for (lines) |raw_line| {
        const trimmed = std.mem.trim(u8, trimYamlComment(raw_line), " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        const indent = countLeadingSpaces(raw_line);
        if (!in_dns) {
            if (indent == 0 and std.mem.eql(u8, trimmed, "dns:")) {
                in_dns = true;
                dns_indent = indent;
            }
            continue;
        }
        if (indent <= dns_indent) break;
        if (splitYamlKeyValue(trimmed)) |kv| {
            const k = std.mem.trim(u8, kv.key, " \t'\"");
            if (stringEqualsIgnoreCase(k, "use-hosts")) {
                const v = std.mem.trim(u8, kv.value, " \t'\"");
                if (yamlScalarBool(v)) |b| return b;
            }
        }
    }
    return true;
}

fn parseClashYamlHosts(allocator: std.mem.Allocator, lines: []const []const u8, entries: *std.ArrayList(ClashHostEntry)) !void {
    if (!clashYamlUseHostsEnabled(lines)) return;

    var in_hosts = false;
    var hosts_indent: usize = 0;
    var idx: usize = 0;
    while (idx < lines.len) {
        const raw_line = lines[idx];
        const trimmed = std.mem.trim(u8, trimYamlComment(raw_line), " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') {
            idx += 1;
            continue;
        }
        const indent = countLeadingSpaces(raw_line);
        if (!in_hosts) {
            if (indent == 0 and std.mem.eql(u8, trimmed, "hosts:")) {
                in_hosts = true;
                hosts_indent = indent;
            }
            idx += 1;
            continue;
        }
        if (indent <= hosts_indent) break;

        if (splitYamlKeyValue(trimmed)) |kv| {
            const raw_key = try yamlUnquoteAlloc(allocator, std.mem.trim(u8, kv.key, " \t"));
            defer allocator.free(raw_key);
            const clean_key = std.mem.trim(u8, raw_key, " \t");
            const val_trimmed = std.mem.trim(u8, kv.value, " \t");

            var resolved_val: ?[]u8 = null;
            errdefer if (resolved_val) |v| allocator.free(v);

            if (val_trimmed.len == 0) {
                // Block list under key:
                //   example.com:
                //     - 1.2.3.4
                var j = idx + 1;
                var first_any: ?[]u8 = null;
                errdefer if (first_any) |v| allocator.free(v);
                while (j < lines.len) : (j += 1) {
                    const sub_raw = lines[j];
                    const sub_trimmed = std.mem.trim(u8, trimYamlComment(sub_raw), " \t");
                    if (sub_trimmed.len == 0 or sub_trimmed[0] == '#') continue;
                    const sub_indent = countLeadingSpaces(sub_raw);
                    if (sub_indent <= indent and !std.mem.startsWith(u8, sub_trimmed, "- ")) break;
                    if (!std.mem.startsWith(u8, sub_trimmed, "- ")) break;
                    const item_raw = try yamlUnquoteAlloc(allocator, std.mem.trim(u8, sub_trimmed[2..], " \t"));
                    const item_clean = std.mem.trim(u8, item_raw, " \t[]");
                    if (isValidClashHostTarget(item_clean)) {
                        const owned = try allocator.dupe(u8, item_clean);
                        if (std.mem.indexOfScalar(u8, owned, ':') == null) {
                            if (first_any) |v| allocator.free(v);
                            first_any = owned;
                            allocator.free(item_raw);
                            // Advance past remaining items in this list
                            j += 1;
                            while (j < lines.len) : (j += 1) {
                                const rem_raw = lines[j];
                                const rem_trimmed = std.mem.trim(u8, trimYamlComment(rem_raw), " \t");
                                if (rem_trimmed.len == 0 or rem_trimmed[0] == '#') continue;
                                const rem_indent = countLeadingSpaces(rem_raw);
                                if (rem_indent <= indent and !std.mem.startsWith(u8, rem_trimmed, "- ")) break;
                                if (!std.mem.startsWith(u8, rem_trimmed, "- ")) break;
                            }
                            break;
                        } else if (first_any == null) {
                            first_any = owned;
                        } else {
                            allocator.free(owned);
                        }
                    }
                    allocator.free(item_raw);
                }
                resolved_val = first_any;
                idx = j;
            } else if (val_trimmed.len >= 2 and val_trimmed[0] == '[' and val_trimmed[val_trimmed.len - 1] == ']') {
                resolved_val = try extractFirstValidClashHostFromInlineListAlloc(allocator, val_trimmed);
                idx += 1;
            } else {
                const unq = try yamlUnquoteAlloc(allocator, val_trimmed);
                const clean_v = std.mem.trim(u8, unq, " \t[]");
                if (isValidClashHostTarget(clean_v)) {
                    resolved_val = try allocator.dupe(u8, clean_v);
                }
                allocator.free(unq);
                idx += 1;
            }

            if (resolved_val) |rv| {
                if (isValidClashHostKey(clean_key)) {
                    const lower_key = try asciiLowerAlloc(allocator, clean_key);
                    var replaced = false;
                    for (entries.items) |*existing| {
                        if (std.mem.eql(u8, existing.key, lower_key)) {
                            allocator.free(existing.value);
                            existing.value = rv;
                            allocator.free(lower_key);
                            replaced = true;
                            break;
                        }
                    }
                    if (!replaced) {
                        try entries.append(allocator, .{ .key = lower_key, .value = rv });
                    }
                } else {
                    allocator.free(rv);
                }
            }
            continue;
        }
        idx += 1;
    }
}

fn lookupClashHostTarget(entries: []const ClashHostEntry, host: []const u8) ?[]const u8 {
    var current = host;
    var hops: usize = 0;
    var matched = false;
    while (hops < 4) : (hops += 1) {
        var next_target: ?[]const u8 = null;
        for (entries) |entry| {
            if (stringEqualsIgnoreCase(entry.key, current)) {
                next_target = entry.value;
                break;
            }
        }
        if (next_target) |t| {
            if (stringEqualsIgnoreCase(t, current)) break;
            current = t;
            matched = true;
        } else {
            break;
        }
    }
    return if (matched) current else null;
}

fn applyClashHostOverrideToProxy(allocator: std.mem.Allocator, proxy: *ClashProxy, hosts: []const ClashHostEntry) !void {
    if (hosts.len == 0) return;
    const orig_server = proxy.server orelse return;
    if (orig_server.len == 0) return;
    const target = lookupClashHostTarget(hosts, orig_server) orelse return;
    if (stringEqualsIgnoreCase(target, orig_server)) return;

    // Preserve original domain as TLS SNI when SNI wasn't explicitly set.
    if (!isClashHostIpLiteral(orig_server)) {
        const has_sni = if (proxy.sni) |v| v.len > 0 else false;
        const disable_sni = proxy.disable_sni orelse false;
        if (!has_sni and !disable_sni) {
            if (proxy.proxy_type) |ptype| {
                const needs_tls_sni =
                    stringEqualsIgnoreCase(ptype, "trojan") or
                    stringEqualsIgnoreCase(ptype, "hysteria2") or
                    stringEqualsIgnoreCase(ptype, "hy2") or
                    stringEqualsIgnoreCase(ptype, "tuic") or
                    stringEqualsIgnoreCase(ptype, "anytls") or
                    ((stringEqualsIgnoreCase(ptype, "vmess") or
                        stringEqualsIgnoreCase(ptype, "vless") or
                        stringEqualsIgnoreCase(ptype, "socks5") or
                        stringEqualsIgnoreCase(ptype, "socks")) and
                        (proxy.tls orelse false) and
                        proxy.reality_public_key == null);
                if (needs_tls_sni) {
                    if (proxy.sni) |old_sni| allocator.free(old_sni);
                    proxy.sni = try allocator.dupe(u8, orig_server);
                }
            }
        }
    }

    const new_server = try allocator.dupe(u8, target);
    allocator.free(orig_server);
    proxy.server = new_server;

    if (proxy.xhttp_download.present) {
        if (proxy.xhttp_download.server) |orig_dl_server| {
            if (orig_dl_server.len > 0) {
                if (lookupClashHostTarget(hosts, orig_dl_server)) |dl_target| {
                    if (!stringEqualsIgnoreCase(dl_target, orig_dl_server)) {
                        if (!isClashHostIpLiteral(orig_dl_server)) {
                            const has_dl_sni = (if (proxy.xhttp_download.sni) |v| v.len > 0 else false) or
                                (if (proxy.sni) |v| v.len > 0 else false);
                            const dl_tls_enabled = proxy.xhttp_download.tls orelse (proxy.tls orelse false);
                            const dl_is_reality = if (proxy.xhttp_download.reality_opts_present)
                                proxy.xhttp_download.reality_public_key != null
                            else
                                (dl_tls_enabled and proxy.reality_public_key != null);
                            if (!has_dl_sni and dl_tls_enabled and !dl_is_reality) {
                                setOwnedOptionalString(allocator, &proxy.xhttp_download.sni, try allocator.dupe(u8, orig_dl_server));
                            }
                        }
                        const new_dl_server = try allocator.dupe(u8, dl_target);
                        allocator.free(orig_dl_server);
                        proxy.xhttp_download.server = new_dl_server;
                    }
                }
            }
        }
    }
}

fn parseClashYamlIntoResult(allocator: std.mem.Allocator, content: []const u8, options: Options, result: *ParseResult) !void {
    var lines = std.ArrayList([]const u8){};
    defer lines.deinit(allocator);

    var split = std.mem.splitScalar(u8, trimBom(content), '\n');
    while (split.next()) |line| {
        try lines.append(allocator, std.mem.trimRight(u8, line, "\r"));
    }

    var hosts = std.ArrayList(ClashHostEntry){};
    defer {
        for (hosts.items) |*entry| entry.deinit(allocator);
        hosts.deinit(allocator);
    }
    try parseClashYamlHosts(allocator, lines.items, &hosts);

    var in_proxies = false;
    var proxies_indent: usize = 0;
    var idx: usize = 0;
    while (idx < lines.items.len) {
        const raw_line = lines.items[idx];
        const no_comment = trimYamlComment(raw_line);
        const trimmed = std.mem.trim(u8, no_comment, " \t");

        if (!in_proxies) {
            if (trimmed.len == 0 or trimmed[0] == '#') {
                idx += 1;
                continue;
            }
            if (std.mem.eql(u8, trimmed, "proxies:") or std.mem.eql(u8, trimmed, "Proxy:")) {
                in_proxies = true;
                proxies_indent = countLeadingSpaces(raw_line);
            }
            idx += 1;
            continue;
        }

        if (trimmed.len == 0 or trimmed[0] == '#') {
            idx += 1;
            continue;
        }

        const indent = countLeadingSpaces(raw_line);
        const is_item = std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ");
        if (indent <= proxies_indent and !is_item) break;
        if (!is_item) {
            idx += 1;
            continue;
        }

        result.total_lines += 1;
        result.uri_lines += 1;

        var proxy = ClashProxy{};
        defer proxy.deinit(allocator);
        const next_idx = try parseClashProxyBlock(allocator, lines.items, idx, proxies_indent, &proxy);
        idx = next_idx;

        try applyClashHostOverrideToProxy(allocator, &proxy, hosts.items);

        const node = clashProxyToNormalizedNode(allocator, proxy, options) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.UnsupportedScheme => {
                result.ignored_lines += 1;
                continue;
            },
            else => {
                result.invalid_lines += 1;
                continue;
            },
        };
        try result.addOwnedNode(allocator, node);
    }
}

fn parseClashProxyBlock(allocator: std.mem.Allocator, lines: []const []const u8, start_idx: usize, proxies_indent: usize, proxy: *ClashProxy) !usize {
    const first_line = lines[start_idx];
    const item_indent = countLeadingSpaces(first_line);
    const trimmed_first = std.mem.trim(u8, trimYamlComment(first_line), " \t");
    const is_bare_dash = std.mem.eql(u8, trimmed_first, "-");
    if (!is_bare_dash and !std.mem.startsWith(u8, trimmed_first, "- ")) return error.InvalidUri;

    const first_rest = if (is_bare_dash) "" else std.mem.trim(u8, trimmed_first[2..], " \t");
    if (first_rest.len > 0) {
        if (first_rest[0] == '{') {
            if (first_rest.len < 2 or first_rest[first_rest.len - 1] != '}') return error.InvalidUri;
            try parseClashFlowMapIntoProxy(allocator, proxy, .root, first_rest[1 .. first_rest.len - 1]);
        } else {
            try parseClashYamlKeyValueLine(allocator, proxy, .root, first_rest);
        }
    }

    var stack: [8]ClashSectionFrame = undefined;
    var stack_len: usize = 0;
    var idx = start_idx + 1;
    while (idx < lines.len) {
        const raw_line = lines[idx];
        const no_comment = trimYamlComment(raw_line);
        const trimmed = std.mem.trim(u8, no_comment, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') {
            idx += 1;
            continue;
        }

        const indent = countLeadingSpaces(raw_line);
        if (indent <= proxies_indent) break;
        const is_next_item = std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ");
        if (indent == item_indent and is_next_item) break;

        while (stack_len > 0 and indent <= stack[stack_len - 1].indent) {
            stack_len -= 1;
        }
        const section: ClashSection = if (stack_len > 0) stack[stack_len - 1].section else .root;

        switch (section) {
            .root => {
                if (indent <= item_indent) {
                    idx += 1;
                    continue;
                }
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0) {
                    const next_sec: ?ClashSection = if (stringEqualsIgnoreCase(kv.key, "plugin-opts"))
                        .plugin_opts
                    else if (stringEqualsIgnoreCase(kv.key, "ws-opts"))
                        .ws_opts
                    else if (stringEqualsIgnoreCase(kv.key, "ws-headers"))
                        .ws_headers
                    else if (stringEqualsIgnoreCase(kv.key, "grpc-opts"))
                        .grpc_opts
                    else if (stringEqualsIgnoreCase(kv.key, "h2-opts"))
                        .h2_opts
                    else if (stringEqualsIgnoreCase(kv.key, "http-opts"))
                        .http_opts
                    else if (stringEqualsIgnoreCase(kv.key, "xhttp-opts"))
                        .xhttp_opts
                    else if (stringEqualsIgnoreCase(kv.key, "reality-opts"))
                        .reality_opts
                    else if (stringEqualsIgnoreCase(kv.key, "alpn"))
                        .alpn_list
                    else if (stringEqualsIgnoreCase(kv.key, "ss-opts"))
                        .ss_opts
                    else if (stringEqualsIgnoreCase(kv.key, "reserved"))
                        .wg_reserved_list
                    else if (stringEqualsIgnoreCase(kv.key, "dns") or stringEqualsIgnoreCase(kv.key, "remote-dns") or stringEqualsIgnoreCase(kv.key, "remoteDNS"))
                        .wg_dns_list
                    else if (stringEqualsIgnoreCase(kv.key, "allowed-ips") or stringEqualsIgnoreCase(kv.key, "allowedIPs"))
                        .wg_allowed_ips_list
                    else if (stringEqualsIgnoreCase(kv.key, "peers"))
                        .wg_peers_list
                    else
                        null;
                    if (next_sec) |ns| {
                        if (stack_len < stack.len) {
                            stack[stack_len] = .{ .section = ns, .indent = indent };
                            stack_len += 1;
                        }
                    } else if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = .ignored, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }

                if (kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                    const nested_section: ?ClashSection = if (stringEqualsIgnoreCase(kv.key, "plugin-opts"))
                        .plugin_opts
                    else if (stringEqualsIgnoreCase(kv.key, "ws-opts"))
                        .ws_opts
                    else if (stringEqualsIgnoreCase(kv.key, "ws-headers"))
                        .ws_headers
                    else if (stringEqualsIgnoreCase(kv.key, "grpc-opts"))
                        .grpc_opts
                    else if (stringEqualsIgnoreCase(kv.key, "h2-opts"))
                        .h2_opts
                    else if (stringEqualsIgnoreCase(kv.key, "http-opts"))
                        .http_opts
                    else if (stringEqualsIgnoreCase(kv.key, "xhttp-opts"))
                        .xhttp_opts
                    else if (stringEqualsIgnoreCase(kv.key, "reality-opts"))
                        .reality_opts
                    else if (stringEqualsIgnoreCase(kv.key, "ss-opts"))
                        .ss_opts
                    else
                        null;
                    if (nested_section) |ns| {
                        try parseClashFlowMapIntoProxy(allocator, proxy, ns, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    }
                }
                if (stringEqualsIgnoreCase(kv.key, "alpn")) {
                    try parseClashYamlAlpnValue(allocator, proxy, kv.value);
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .root, kv.key, kv.value);
                idx += 1;
            },
            .plugin_opts, .grpc_opts, .reality_opts, .ss_opts, .xhttp_headers, .xhttp_reuse, .xhttp_download_headers, .xhttp_download_reality_opts, .xhttp_download_reuse => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0) {
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = .ignored, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, section, kv.key, kv.value);
                idx += 1;
            },
            .xhttp_opts => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0) {
                    const next_sec: ClashSection = if (stringEqualsIgnoreCase(kv.key, "download-settings")) blk: {
                        proxy.xhttp_download.present = true;
                        break :blk .xhttp_download;
                    } else if (stringEqualsIgnoreCase(kv.key, "headers"))
                        .xhttp_headers
                    else if (stringEqualsIgnoreCase(kv.key, "reuse-settings"))
                        .xhttp_reuse
                    else
                        .ignored;
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = next_sec, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                if (kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                    if (stringEqualsIgnoreCase(kv.key, "download-settings")) {
                        proxy.xhttp_download.present = true;
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    } else if (stringEqualsIgnoreCase(kv.key, "headers")) {
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_headers, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    } else if (stringEqualsIgnoreCase(kv.key, "reuse-settings")) {
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_reuse, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    }
                }
                try assignClashProxyScalar(allocator, proxy, .xhttp_opts, kv.key, kv.value);
                idx += 1;
            },
            .xhttp_download => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0) {
                    const next_sec: ClashSection = if (stringEqualsIgnoreCase(kv.key, "headers"))
                        .xhttp_download_headers
                    else if (stringEqualsIgnoreCase(kv.key, "reality-opts")) blk: {
                        proxy.xhttp_download.reality_opts_present = true;
                        break :blk .xhttp_download_reality_opts;
                    }
                    else if (stringEqualsIgnoreCase(kv.key, "alpn"))
                        .xhttp_download_alpn_list
                    else if (stringEqualsIgnoreCase(kv.key, "reuse-settings"))
                        .xhttp_download_reuse
                    else
                        .ignored;
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = next_sec, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                if (kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                    if (stringEqualsIgnoreCase(kv.key, "headers")) {
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_headers, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    } else if (stringEqualsIgnoreCase(kv.key, "reality-opts")) {
                        proxy.xhttp_download.reality_opts_present = true;
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_reality_opts, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    } else if (stringEqualsIgnoreCase(kv.key, "reuse-settings")) {
                        try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_reuse, kv.value[1 .. kv.value.len - 1]);
                        idx += 1;
                        continue;
                    }
                }
                if (stringEqualsIgnoreCase(kv.key, "alpn")) {
                    try parseClashYamlAlpnIntoSlot(allocator, &proxy.xhttp_download.alpn, kv.value);
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .xhttp_download, kv.key, kv.value);
                idx += 1;
            },
            .xhttp_download_alpn_list => {
                if (std.mem.startsWith(u8, trimmed, "- ")) {
                    const value = std.mem.trim(u8, trimmed[2..], " \t");
                    try appendAlpnToSlot(allocator, &proxy.xhttp_download.alpn, value);
                }
                idx += 1;
            },
            .ignored => {
                idx += 1;
            },
            .ws_opts => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0 and stringEqualsIgnoreCase(kv.key, "headers")) {
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = .ws_headers, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                if (stringEqualsIgnoreCase(kv.key, "headers") and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .ws_headers, kv.value[1 .. kv.value.len - 1]);
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .ws_opts, kv.key, kv.value);
                idx += 1;
            },
            .ws_headers => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                try assignClashProxyScalar(allocator, proxy, .ws_headers, kv.key, kv.value);
                idx += 1;
            },
            .h2_opts => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0 and stringEqualsIgnoreCase(kv.key, "host")) {
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = .h2_host_list, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .h2_opts, kv.key, kv.value);
                idx += 1;
            },
            .h2_host_list => {
                if (std.mem.startsWith(u8, trimmed, "- ") and proxy.h2_host == null) {
                    const value = try yamlUnquoteAlloc(allocator, std.mem.trim(u8, trimmed[2..], " \t"));
                    if (value.len > 0) setOwnedOptionalString(allocator, &proxy.h2_host, value) else allocator.free(value);
                }
                idx += 1;
            },
            .http_opts => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0) {
                    if (stringEqualsIgnoreCase(kv.key, "path")) {
                        if (stack_len < stack.len) {
                            stack[stack_len] = .{ .section = .http_path_list, .indent = indent };
                            stack_len += 1;
                        }
                    } else if (stringEqualsIgnoreCase(kv.key, "headers")) {
                        if (stack_len < stack.len) {
                            stack[stack_len] = .{ .section = .http_headers, .indent = indent };
                            stack_len += 1;
                        }
                    }
                    idx += 1;
                    continue;
                }
                if (stringEqualsIgnoreCase(kv.key, "headers") and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .http_headers, kv.value[1 .. kv.value.len - 1]);
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .http_opts, kv.key, kv.value);
                idx += 1;
            },
            .http_path_list => {
                if (std.mem.startsWith(u8, trimmed, "- ") and proxy.http_path == null) {
                    const value = try yamlUnquoteAlloc(allocator, std.mem.trim(u8, trimmed[2..], " \t"));
                    if (value.len > 0) setOwnedOptionalString(allocator, &proxy.http_path, value) else allocator.free(value);
                }
                idx += 1;
            },
            .http_headers => {
                const kv = splitYamlKeyValue(trimmed) orelse {
                    idx += 1;
                    continue;
                };
                if (kv.value.len == 0 and stringEqualsIgnoreCase(kv.key, "host")) {
                    if (stack_len < stack.len) {
                        stack[stack_len] = .{ .section = .http_host_list, .indent = indent };
                        stack_len += 1;
                    }
                    idx += 1;
                    continue;
                }
                try assignClashProxyScalar(allocator, proxy, .http_headers, kv.key, kv.value);
                idx += 1;
            },
            .http_host_list => {
                if (std.mem.startsWith(u8, trimmed, "- ") and proxy.http_host == null) {
                    const value = try yamlUnquoteAlloc(allocator, std.mem.trim(u8, trimmed[2..], " \t"));
                    if (value.len > 0) setOwnedOptionalString(allocator, &proxy.http_host, value) else allocator.free(value);
                }
                idx += 1;
            },
            .alpn_list => {
                if (std.mem.startsWith(u8, trimmed, "- ")) {
                    const value = std.mem.trim(u8, trimmed[2..], " \t");
                    try appendClashProxyAlpn(allocator, proxy, value);
                }
                idx += 1;
            },
            .wg_reserved_list => {
                if (std.mem.startsWith(u8, trimmed, "- ")) {
                    try appendCsvTokenToSlot(allocator, &proxy.wg_reserved, std.mem.trim(u8, trimmed[2..], " \t"));
                }
                idx += 1;
            },
            .wg_dns_list => {
                if (std.mem.startsWith(u8, trimmed, "- ")) {
                    try appendCsvTokenToSlot(allocator, &proxy.wg_dns, std.mem.trim(u8, trimmed[2..], " \t"));
                }
                idx += 1;
            },
            .wg_allowed_ips_list => {
                if (std.mem.startsWith(u8, trimmed, "- ")) {
                    try appendCsvTokenToSlot(allocator, &proxy.wg_allowed_ips, std.mem.trim(u8, trimmed[2..], " \t"));
                }
                idx += 1;
            },
            .wg_peers_list => {
                const is_peer_item = std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ");
                if (is_peer_item) {
                    proxy.wg_peer_count += 1;
                    if (proxy.wg_peer_count == 1) {
                        const rest_peer = if (trimmed.len <= 1) "" else std.mem.trim(u8, trimmed[2..], " \t");
                        if (rest_peer.len >= 2 and rest_peer[0] == '{' and rest_peer[rest_peer.len - 1] == '}') {
                            try parseClashFlowMapIntoProxy(allocator, proxy, .wg_peers_list, rest_peer[1 .. rest_peer.len - 1]);
                        } else if (rest_peer.len > 0) {
                            try parseClashYamlKeyValueLine(allocator, proxy, .wg_peers_list, rest_peer);
                        }
                    }
                    idx += 1;
                    continue;
                }
                if (proxy.wg_peer_count == 1) {
                    if (splitYamlKeyValue(trimmed)) |kv| {
                        if (kv.value.len == 0) {
                            const next_peer_sec: ClashSection = if (stringEqualsIgnoreCase(kv.key, "reserved"))
                                .wg_peer_reserved_list
                            else if (stringEqualsIgnoreCase(kv.key, "allowed-ips") or stringEqualsIgnoreCase(kv.key, "allowedIPs"))
                                .wg_peer_allowed_ips_list
                            else
                                .ignored;
                            if (stack_len < stack.len) {
                                stack[stack_len] = .{ .section = next_peer_sec, .indent = indent };
                                stack_len += 1;
                            }
                            idx += 1;
                            continue;
                        }
                        try assignClashProxyScalar(allocator, proxy, .wg_peers_list, kv.key, kv.value);
                    }
                }
                idx += 1;
            },
            .wg_peer_reserved_list => {
                if (proxy.wg_peer_count == 1 and std.mem.startsWith(u8, trimmed, "- ")) {
                    try appendCsvTokenToSlot(allocator, &proxy.wg_peer_reserved, std.mem.trim(u8, trimmed[2..], " \t"));
                }
                idx += 1;
            },
            .wg_peer_allowed_ips_list => {
                if (proxy.wg_peer_count == 1 and std.mem.startsWith(u8, trimmed, "- ")) {
                    try appendCsvTokenToSlot(allocator, &proxy.wg_peer_allowed_ips, std.mem.trim(u8, trimmed[2..], " \t"));
                }
                idx += 1;
            },
        }
    }

    return idx;
}

fn countLeadingSpaces(line: []const u8) usize {
    var idx: usize = 0;
    while (idx < line.len and line[idx] == ' ') : (idx += 1) {}
    return idx;
}

fn trimYamlComment(line: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    var escape = false;
    for (line, 0..) |ch, idx| {
        if (escape) {
            escape = false;
            continue;
        }
        if (in_double and ch == '\\') {
            escape = true;
            continue;
        }
        if (!in_double and ch == '\'') {
            in_single = !in_single;
            continue;
        }
        if (!in_single and ch == '"') {
            in_double = !in_double;
            continue;
        }
        if (!in_single and !in_double and ch == '#') {
            if (idx == 0 or line[idx - 1] == ' ' or line[idx - 1] == '\t') {
                return std.mem.trimRight(u8, line[0..idx], " \t");
            }
        }
    }
    return std.mem.trimRight(u8, line, " \t");
}

fn splitYamlKeyValue(line: []const u8) ?struct { key: []const u8, value: []const u8 } {
    const colon = findTopLevelColon(line) orelse return null;
    var key = std.mem.trim(u8, line[0..colon], " \t");
    if (key.len >= 2 and ((key[0] == '"' and key[key.len - 1] == '"') or (key[0] == '\'' and key[key.len - 1] == '\''))) {
        key = key[1 .. key.len - 1];
    }
    const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
    if (key.len == 0) return null;
    return .{ .key = key, .value = value };
}

fn findTopLevelColon(line: []const u8) ?usize {
    var in_single = false;
    var in_double = false;
    var escape = false;
    var brace_depth: usize = 0;
    var bracket_depth: usize = 0;
    for (line, 0..) |ch, idx| {
        if (escape) {
            escape = false;
            continue;
        }
        if (in_double and ch == '\\') {
            escape = true;
            continue;
        }
        if (!in_double and ch == '\'') {
            in_single = !in_single;
            continue;
        }
        if (!in_single and ch == '"') {
            in_double = !in_double;
            continue;
        }
        if (in_single or in_double) continue;
        switch (ch) {
            '{' => brace_depth += 1,
            '}' => {
                if (brace_depth > 0) brace_depth -= 1;
            },
            '[' => bracket_depth += 1,
            ']' => {
                if (bracket_depth > 0) bracket_depth -= 1;
            },
            ':' => if (brace_depth == 0 and bracket_depth == 0) return idx,
            else => {},
        }
    }
    return null;
}

fn parseClashYamlKeyValueLine(allocator: std.mem.Allocator, proxy: *ClashProxy, section: ClashSection, line: []const u8) !void {
    const kv = splitYamlKeyValue(line) orelse return;
    try assignClashProxyScalar(allocator, proxy, section, kv.key, kv.value);
}

fn parseClashFlowMapIntoProxy(allocator: std.mem.Allocator, proxy: *ClashProxy, section: ClashSection, content: []const u8) !void {
    var start: usize = 0;
    var in_single = false;
    var in_double = false;
    var escape = false;
    var brace_depth: usize = 0;
    var bracket_depth: usize = 0;
    var idx: usize = 0;
    while (idx <= content.len) : (idx += 1) {
        const at_end = idx == content.len;
        if (!at_end) {
            const ch = content[idx];
            if (escape) {
                escape = false;
                continue;
            }
            if (in_double and ch == '\\') {
                escape = true;
                continue;
            }
            if (!in_double and ch == '\'') {
                in_single = !in_single;
                continue;
            }
            if (!in_single and ch == '"') {
                in_double = !in_double;
                continue;
            }
            if (in_single or in_double) continue;
            switch (ch) {
                '{' => brace_depth += 1,
                '}' => {
                    if (brace_depth > 0) brace_depth -= 1;
                },
                '[' => bracket_depth += 1,
                ']' => {
                    if (bracket_depth > 0) bracket_depth -= 1;
                },
                ',' => if (brace_depth == 0 and bracket_depth == 0) {},
                else => continue,
            }
            if (!(ch == ',' and brace_depth == 0 and bracket_depth == 0)) continue;
        }

        const segment = std.mem.trim(u8, content[start..idx], " \t");
        if (segment.len > 0) {
            const kv = splitYamlKeyValue(segment) orelse {
                start = idx + 1;
                continue;
            };
            if (section == .root and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                if (stringEqualsIgnoreCase(kv.key, "plugin-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .plugin_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "ws-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .ws_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "ws-headers")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .ws_headers, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "grpc-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .grpc_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "h2-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .h2_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "http-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .http_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "xhttp-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "reality-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .reality_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "ss-opts")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .ss_opts, kv.value[1 .. kv.value.len - 1]);
                } else {
                    try assignClashProxyScalar(allocator, proxy, section, kv.key, kv.value);
                }
            } else if (section == .ws_opts and stringEqualsIgnoreCase(kv.key, "headers") and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                try parseClashFlowMapIntoProxy(allocator, proxy, .ws_headers, kv.value[1 .. kv.value.len - 1]);
            } else if (section == .http_opts and stringEqualsIgnoreCase(kv.key, "headers") and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                try parseClashFlowMapIntoProxy(allocator, proxy, .http_headers, kv.value[1 .. kv.value.len - 1]);
            } else if (section == .xhttp_opts and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                if (stringEqualsIgnoreCase(kv.key, "download-settings")) {
                    proxy.xhttp_download.present = true;
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "headers")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_headers, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "reuse-settings")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_reuse, kv.value[1 .. kv.value.len - 1]);
                }
            } else if (section == .xhttp_download and kv.value.len > 1 and kv.value[0] == '{' and kv.value[kv.value.len - 1] == '}') {
                if (stringEqualsIgnoreCase(kv.key, "headers")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_headers, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "reality-opts")) {
                    proxy.xhttp_download.reality_opts_present = true;
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_reality_opts, kv.value[1 .. kv.value.len - 1]);
                } else if (stringEqualsIgnoreCase(kv.key, "reuse-settings")) {
                    try parseClashFlowMapIntoProxy(allocator, proxy, .xhttp_download_reuse, kv.value[1 .. kv.value.len - 1]);
                }
            } else if (stringEqualsIgnoreCase(kv.key, "alpn")) {
                if (section == .xhttp_download) {
                    try parseClashYamlAlpnIntoSlot(allocator, &proxy.xhttp_download.alpn, kv.value);
                } else if (section == .root) {
                    try parseClashYamlAlpnValue(allocator, proxy, kv.value);
                }
            } else {
                try assignClashProxyScalar(allocator, proxy, section, kv.key, kv.value);
            }
        }
        start = idx + 1;
    }
}

fn parseClashYamlAlpnIntoSlot(allocator: std.mem.Allocator, slot: *?[]u8, raw_value: []const u8) !void {
    const value = std.mem.trim(u8, raw_value, " \t");
    if (value.len >= 2 and value[0] == '[' and value[value.len - 1] == ']') {
        var start: usize = 1;
        var in_single = false;
        var in_double = false;
        var escape = false;
        var idx: usize = 1;
        while (idx <= value.len - 1) : (idx += 1) {
            const at_end = idx == value.len - 1;
            if (!at_end) {
                const ch = value[idx];
                if (escape) {
                    escape = false;
                    continue;
                }
                if (in_double and ch == '\\') {
                    escape = true;
                    continue;
                }
                if (!in_double and ch == '\'') {
                    in_single = !in_single;
                    continue;
                }
                if (!in_single and ch == '"') {
                    in_double = !in_double;
                    continue;
                }
                if (in_single or in_double or ch != ',') continue;
            }
            const segment = std.mem.trim(u8, value[start..idx], " \t");
            if (segment.len > 0) try appendAlpnToSlot(allocator, slot, segment);
            start = idx + 1;
        }
        return;
    }
    try appendAlpnToSlot(allocator, slot, value);
}

fn parseClashYamlAlpnValue(allocator: std.mem.Allocator, proxy: *ClashProxy, raw_value: []const u8) !void {
    return parseClashYamlAlpnIntoSlot(allocator, &proxy.alpn, raw_value);
}

fn yamlScalarBool(value: []const u8) ?bool {
    if (stringEqualsIgnoreCase(value, "true") or stringEqualsIgnoreCase(value, "yes") or stringEqualsIgnoreCase(value, "on") or std.mem.eql(u8, value, "1")) return true;
    if (stringEqualsIgnoreCase(value, "false") or stringEqualsIgnoreCase(value, "no") or stringEqualsIgnoreCase(value, "off") or std.mem.eql(u8, value, "0")) return false;
    return null;
}

fn appendUnicodeScalar(allocator: std.mem.Allocator, out: *std.ArrayList(u8), cp_u32: u32) !bool {
    if (cp_u32 > 0x10FFFF or (cp_u32 >= 0xD800 and cp_u32 <= 0xDFFF)) return false;
    var buf: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(@intCast(cp_u32), &buf) catch return false;
    try out.appendSlice(allocator, buf[0..n]);
    return true;
}

fn yamlUnquoteAlloc(allocator: std.mem.Allocator, raw_value: []const u8) ![]u8 {
    const value = std.mem.trim(u8, raw_value, " \t");
    if (value.len >= 2 and value[0] == '"' and value[value.len - 1] == '"') {
        var out = std.ArrayList(u8){};
        defer out.deinit(allocator);
        const end = value.len - 1;
        var idx: usize = 1;
        while (idx < end) : (idx += 1) {
            const ch = value[idx];
            if (ch == '\\' and idx + 1 < end) {
                idx += 1;
                switch (value[idx]) {
                    'U' => {
                        if (idx + 8 < end) {
                            if (std.fmt.parseInt(u32, value[idx + 1 .. idx + 9], 16)) |cp| {
                                if (try appendUnicodeScalar(allocator, &out, cp)) {
                                    idx += 8;
                                    continue;
                                }
                            } else |_| {}
                        }
                        try out.append(allocator, 'U');
                    },
                    'u' => {
                        if (idx + 4 < end) {
                            if (std.fmt.parseInt(u16, value[idx + 1 .. idx + 5], 16)) |hi| {
                                if (hi >= 0xD800 and hi <= 0xDBFF and idx + 10 < end and value[idx + 5] == '\\' and value[idx + 6] == 'u') {
                                    if (std.fmt.parseInt(u16, value[idx + 7 .. idx + 11], 16)) |lo| {
                                        if (lo >= 0xDC00 and lo <= 0xDFFF) {
                                            const cp: u32 = 0x10000 + ((@as(u32, hi - 0xD800) << 10) | @as(u32, lo - 0xDC00));
                                            if (try appendUnicodeScalar(allocator, &out, cp)) {
                                                idx += 10;
                                                continue;
                                            }
                                        }
                                    } else |_| {}
                                } else if (try appendUnicodeScalar(allocator, &out, hi)) {
                                    idx += 4;
                                    continue;
                                }
                            } else |_| {}
                        }
                        try out.append(allocator, 'u');
                    },
                    'x' => {
                        if (idx + 2 < end) {
                            if (std.fmt.parseInt(u8, value[idx + 1 .. idx + 3], 16)) |b| {
                                if (try appendUnicodeScalar(allocator, &out, b)) {
                                    idx += 2;
                                    continue;
                                }
                            } else |_| {}
                        }
                        try out.append(allocator, 'x');
                    },
                    '0' => try out.append(allocator, 0),
                    'a' => try out.append(allocator, 0x07),
                    'b' => try out.append(allocator, 0x08),
                    't' => try out.append(allocator, '\t'),
                    'n' => try out.append(allocator, '\n'),
                    'v' => try out.append(allocator, 0x0b),
                    'f' => try out.append(allocator, 0x0c),
                    'r' => try out.append(allocator, '\r'),
                    'e' => try out.append(allocator, 0x1b),
                    ' ', '"', '/', '\\' => try out.append(allocator, value[idx]),
                    else => try out.append(allocator, value[idx]),
                }
                continue;
            }
            try out.append(allocator, ch);
        }
        return try out.toOwnedSlice(allocator);
    }
    if (value.len >= 2 and value[0] == '\'' and value[value.len - 1] == '\'') {
        var out = std.ArrayList(u8){};
        defer out.deinit(allocator);
        var idx: usize = 1;
        while (idx + 1 < value.len) : (idx += 1) {
            if (value[idx] == '\'' and idx + 2 < value.len and value[idx + 1] == '\'') {
                try out.append(allocator, '\'');
                idx += 1;
                continue;
            }
            try out.append(allocator, value[idx]);
        }
        return try out.toOwnedSlice(allocator);
    }
    return try allocator.dupe(u8, value);
}

fn setOwnedOptionalString(allocator: std.mem.Allocator, slot: *?[]u8, owned: []u8) void {
    if (slot.*) |value| allocator.free(value);
    slot.* = owned;
}

fn appendAlpnToSlot(allocator: std.mem.Allocator, slot: *?[]u8, raw_value: []const u8) !void {
    const value = try yamlUnquoteAlloc(allocator, raw_value);
    errdefer allocator.free(value);
    if (value.len == 0) {
        allocator.free(value);
        return;
    }
    if (slot.*) |old| {
        const joined = try std.fmt.allocPrint(allocator, "{s},{s}", .{ old, value });
        allocator.free(old);
        allocator.free(value);
        slot.* = joined;
    } else {
        slot.* = value;
    }
}

fn appendClashProxyAlpn(allocator: std.mem.Allocator, proxy: *ClashProxy, raw_value: []const u8) !void {
    return appendAlpnToSlot(allocator, &proxy.alpn, raw_value);
}

fn upsertClashKvEntry(allocator: std.mem.Allocator, list: *std.ArrayList(ClashKvEntry), raw_key: []const u8, owned_value: []u8) !void {
    const clean_key = std.mem.trim(u8, raw_key, " \t");
    if (clean_key.len == 0) {
        allocator.free(owned_value);
        return;
    }
    for (list.items) |*entry| {
        if (stringEqualsIgnoreCase(entry.key, clean_key)) {
            allocator.free(entry.value);
            entry.value = owned_value;
            return;
        }
    }
    const key_dup = try allocator.dupe(u8, clean_key);
    errdefer allocator.free(key_dup);
    try list.append(allocator, .{ .key = key_dup, .value = owned_value });
}

fn assignClashXhttpReuseField(allocator: std.mem.Allocator, reuse: *ClashXhttpReuse, key: []const u8, value: []u8) bool {
    if (stringEqualsIgnoreCase(key, "max-concurrency") or stringEqualsIgnoreCase(key, "maxConcurrency")) {
        setOwnedOptionalString(allocator, &reuse.max_concurrency, value);
        return true;
    }
    if (stringEqualsIgnoreCase(key, "max-connections") or stringEqualsIgnoreCase(key, "maxConnections")) {
        setOwnedOptionalString(allocator, &reuse.max_connections, value);
        return true;
    }
    if (stringEqualsIgnoreCase(key, "c-max-reuse-times") or stringEqualsIgnoreCase(key, "cMaxReuseTimes")) {
        setOwnedOptionalString(allocator, &reuse.c_max_reuse_times, value);
        return true;
    }
    if (stringEqualsIgnoreCase(key, "h-max-request-times") or stringEqualsIgnoreCase(key, "hMaxRequestTimes")) {
        setOwnedOptionalString(allocator, &reuse.h_max_request_times, value);
        return true;
    }
    if (stringEqualsIgnoreCase(key, "h-max-reusable-secs") or stringEqualsIgnoreCase(key, "hMaxReusableSecs")) {
        setOwnedOptionalString(allocator, &reuse.h_max_reusable_secs, value);
        return true;
    }
    if (stringEqualsIgnoreCase(key, "h-keep-alive-period") or stringEqualsIgnoreCase(key, "hKeepAlivePeriod")) {
        setOwnedOptionalString(allocator, &reuse.h_keep_alive_period, value);
        return true;
    }
    return false;
}

fn extractFirstYamlScalarAlloc(allocator: std.mem.Allocator, raw_value: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw_value, " \t");
    if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
        var in_single = false;
        var in_double = false;
        var escape = false;
        var idx: usize = 1;
        while (idx < trimmed.len - 1) : (idx += 1) {
            const ch = trimmed[idx];
            if (escape) {
                escape = false;
                continue;
            }
            if (in_double and ch == '\\') {
                escape = true;
                continue;
            }
            if (!in_double and ch == '\'') {
                in_single = !in_single;
                continue;
            }
            if (!in_single and ch == '"') {
                in_double = !in_double;
                continue;
            }
            if (!in_single and !in_double and ch == ',') break;
        }
        return yamlUnquoteAlloc(allocator, std.mem.trim(u8, trimmed[1..idx], " \t"));
    }
    return yamlUnquoteAlloc(allocator, trimmed);
}

fn assignClashProxyScalar(allocator: std.mem.Allocator, proxy: *ClashProxy, section: ClashSection, raw_key: []const u8, raw_value: []const u8) !void {
    if (raw_value.len == 0) return;
    const key = std.mem.trim(u8, raw_key, " \t");
    const value = try yamlUnquoteAlloc(allocator, raw_value);
    errdefer allocator.free(value);

    switch (section) {
        .root => {
            if (proxy.anytls_options.set(key, value) catch blk: {
                proxy.invalid_anytls_option = true;
                break :blk true;
            }) {
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "name")) {
                setOwnedOptionalString(allocator, &proxy.name, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "type")) {
                setOwnedOptionalString(allocator, &proxy.proxy_type, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "server")) {
                setOwnedOptionalString(allocator, &proxy.server, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "port")) {
                setOwnedOptionalString(allocator, &proxy.port_text, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "ports")) {
                setOwnedOptionalString(allocator, &proxy.ports, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "port-range") or stringEqualsIgnoreCase(key, "port_range") or stringEqualsIgnoreCase(key, "portRange")) {
                setOwnedOptionalString(allocator, &proxy.port_range, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "hop-interval") or stringEqualsIgnoreCase(key, "hop_interval") or stringEqualsIgnoreCase(key, "hopInterval")) {
                setOwnedOptionalString(allocator, &proxy.hop_interval, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "transport")) {
                setOwnedOptionalString(allocator, &proxy.transport, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "multiplexing")) {
                setOwnedOptionalString(allocator, &proxy.multiplexing, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "handshake-mode") or stringEqualsIgnoreCase(key, "handshake_mode") or stringEqualsIgnoreCase(key, "handshakeMode")) {
                setOwnedOptionalString(allocator, &proxy.handshake_mode, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "mtu")) {
                setOwnedOptionalString(allocator, &proxy.mtu, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "traffic-pattern") or stringEqualsIgnoreCase(key, "traffic_pattern") or stringEqualsIgnoreCase(key, "trafficPattern")) {
                setOwnedOptionalString(allocator, &proxy.traffic_pattern, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "cipher")) {
                setOwnedOptionalString(allocator, &proxy.cipher, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "username") or stringEqualsIgnoreCase(key, "user")) {
                setOwnedOptionalString(allocator, &proxy.username, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "password") or stringEqualsIgnoreCase(key, "auth")) {
                setOwnedOptionalString(allocator, &proxy.password, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "uuid")) {
                setOwnedOptionalString(allocator, &proxy.uuid, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "alterId") or stringEqualsIgnoreCase(key, "alter-id")) {
                setOwnedOptionalString(allocator, &proxy.alter_id, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "flow")) {
                setOwnedOptionalString(allocator, &proxy.flow, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "encryption")) {
                setOwnedOptionalString(allocator, &proxy.encryption, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "tls")) {
                proxy.tls = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "ip")) {
                setOwnedOptionalString(allocator, &proxy.ip, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "protocol")) {
                setOwnedOptionalString(allocator, &proxy.protocol, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "protocol-param")) {
                setOwnedOptionalString(allocator, &proxy.protocol_param, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "obfs")) {
                setOwnedOptionalString(allocator, &proxy.obfs, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "obfs-param")) {
                setOwnedOptionalString(allocator, &proxy.obfs_param, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "obfs-password")) {
                setOwnedOptionalString(allocator, &proxy.obfs_password, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "plugin")) {
                setOwnedOptionalString(allocator, &proxy.plugin, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "network")) {
                setOwnedOptionalString(allocator, &proxy.network, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "ws-path")) {
                setOwnedOptionalString(allocator, &proxy.ws_path, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "sni") or stringEqualsIgnoreCase(key, "servername")) {
                setOwnedOptionalString(allocator, &proxy.sni, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "client-fingerprint")) {
                setOwnedOptionalString(allocator, &proxy.fingerprint, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "fingerprint")) {
                if (looksLikeCertPinFingerprint(value)) {
                    setOwnedOptionalString(allocator, &proxy.cert_fingerprint, value);
                } else if (proxy.fingerprint == null) {
                    setOwnedOptionalString(allocator, &proxy.fingerprint, value);
                } else {
                    allocator.free(value);
                }
                return;
            }
            if (stringEqualsIgnoreCase(key, "alpn")) {
                try appendClashProxyAlpn(allocator, proxy, value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "congestion-controller") or stringEqualsIgnoreCase(key, "congestion-control")) {
                setOwnedOptionalString(allocator, &proxy.congestion_control, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "udp-relay-mode")) {
                setOwnedOptionalString(allocator, &proxy.udp_relay_mode, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "disable-sni")) {
                proxy.disable_sni = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "reduce-rtt") or stringEqualsIgnoreCase(key, "zero-rtt-handshake")) {
                proxy.zero_rtt_handshake = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "skip-cert-verify")) {
                proxy.skip_cert_verify = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "tfo")) {
                proxy.tfo = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "private-key") or stringEqualsIgnoreCase(key, "secret-key") or stringEqualsIgnoreCase(key, "secretKey")) {
                setOwnedOptionalString(allocator, &proxy.wg_private_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "public-key") or stringEqualsIgnoreCase(key, "publicKey") or stringEqualsIgnoreCase(key, "peer-public-key")) {
                setOwnedOptionalString(allocator, &proxy.wg_public_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "pre-shared-key") or stringEqualsIgnoreCase(key, "preshared-key") or stringEqualsIgnoreCase(key, "preSharedKey") or stringEqualsIgnoreCase(key, "psk")) {
                setOwnedOptionalString(allocator, &proxy.wg_preshared_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "ipv6")) {
                setOwnedOptionalString(allocator, &proxy.wg_ipv6, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "reserved")) {
                allocator.free(value);
                try appendYamlListOrScalarToSlot(allocator, &proxy.wg_reserved, raw_value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "dns") or stringEqualsIgnoreCase(key, "remote-dns") or stringEqualsIgnoreCase(key, "remoteDNS")) {
                allocator.free(value);
                try appendYamlListOrScalarToSlot(allocator, &proxy.wg_dns, raw_value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "allowed-ips") or stringEqualsIgnoreCase(key, "allowedIPs")) {
                allocator.free(value);
                try appendYamlListOrScalarToSlot(allocator, &proxy.wg_allowed_ips, raw_value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "keepalive") or stringEqualsIgnoreCase(key, "keep-alive") or stringEqualsIgnoreCase(key, "persistent-keepalive")) {
                setOwnedOptionalString(allocator, &proxy.wg_keepalive, value);
                return;
            }
        },
        .plugin_opts => {
            if (stringEqualsIgnoreCase(key, "mode")) {
                setOwnedOptionalString(allocator, &proxy.plugin_mode, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "host")) {
                setOwnedOptionalString(allocator, &proxy.plugin_host, value);
                return;
            }
        },
        .ws_opts => {
            if (stringEqualsIgnoreCase(key, "path")) {
                setOwnedOptionalString(allocator, &proxy.ws_path, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "host")) {
                setOwnedOptionalString(allocator, &proxy.ws_host, value);
                return;
            }
        },
        .ws_headers => {
            if (stringEqualsIgnoreCase(key, "host")) {
                setOwnedOptionalString(allocator, &proxy.ws_host, value);
                return;
            }
        },
        .grpc_opts => {
            if (stringEqualsIgnoreCase(key, "grpc-service-name") or stringEqualsIgnoreCase(key, "serviceName")) {
                setOwnedOptionalString(allocator, &proxy.grpc_service_name, value);
                return;
            }
        },
        .h2_opts => {
            if (stringEqualsIgnoreCase(key, "path")) {
                setOwnedOptionalString(allocator, &proxy.h2_path, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "host")) {
                allocator.free(value);
                const first_host = try extractFirstYamlScalarAlloc(allocator, raw_value);
                if (first_host.len > 0) setOwnedOptionalString(allocator, &proxy.h2_host, first_host) else allocator.free(first_host);
                return;
            }
        },
        .http_opts => {
            if (stringEqualsIgnoreCase(key, "path")) {
                allocator.free(value);
                const first_path = try extractFirstYamlScalarAlloc(allocator, raw_value);
                if (first_path.len > 0) setOwnedOptionalString(allocator, &proxy.http_path, first_path) else allocator.free(first_path);
                return;
            }
        },
        .http_headers => {
            if (stringEqualsIgnoreCase(key, "host")) {
                allocator.free(value);
                const first_host = try extractFirstYamlScalarAlloc(allocator, raw_value);
                if (first_host.len > 0) setOwnedOptionalString(allocator, &proxy.http_host, first_host) else allocator.free(first_host);
                return;
            }
        },
        .xhttp_opts => {
            if (stringEqualsIgnoreCase(key, "path")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_path, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "host")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_host, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "mode")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_mode, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "no-grpc-header") or stringEqualsIgnoreCase(key, "noGRPCHeader")) {
                proxy.xhttp_no_grpc_header = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "x-padding-bytes") or stringEqualsIgnoreCase(key, "xPaddingBytes")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_x_padding_bytes, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "sc-max-each-post-bytes") or stringEqualsIgnoreCase(key, "scMaxEachPostBytes")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_sc_max_each_post_bytes, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "sc-min-posts-interval-ms") or stringEqualsIgnoreCase(key, "scMinPostsIntervalMs")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_sc_min_posts_interval_ms, value);
                return;
            }
        },
        .xhttp_headers => {
            try upsertClashKvEntry(allocator, &proxy.xhttp_headers, key, value);
            return;
        },
        .xhttp_reuse => {
            if (assignClashXhttpReuseField(allocator, &proxy.xhttp_reuse, key, value)) return;
        },
        .xhttp_download => {
            proxy.xhttp_download.present = true;
            if (stringEqualsIgnoreCase(key, "server") or stringEqualsIgnoreCase(key, "address")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.server, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "port")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.port_text, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "path")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.path, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "host")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.host, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "tls")) {
                proxy.xhttp_download.tls = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "sni") or stringEqualsIgnoreCase(key, "servername") or stringEqualsIgnoreCase(key, "server-name")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.sni, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "client-fingerprint")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.fingerprint, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "fingerprint")) {
                if (looksLikeCertPinFingerprint(value)) {
                    setOwnedOptionalString(allocator, &proxy.xhttp_download.cert_fingerprint, value);
                } else if (proxy.xhttp_download.fingerprint == null) {
                    setOwnedOptionalString(allocator, &proxy.xhttp_download.fingerprint, value);
                } else {
                    allocator.free(value);
                }
                return;
            }
            if (stringEqualsIgnoreCase(key, "skip-cert-verify")) {
                proxy.xhttp_download.skip_cert_verify = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "alpn")) {
                try appendAlpnToSlot(allocator, &proxy.xhttp_download.alpn, value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "no-grpc-header") or stringEqualsIgnoreCase(key, "noGRPCHeader")) {
                proxy.xhttp_download.no_grpc_header = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "x-padding-bytes") or stringEqualsIgnoreCase(key, "xPaddingBytes")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.x_padding_bytes, value);
                return;
            }
        },
        .xhttp_download_headers => {
            proxy.xhttp_download.present = true;
            try upsertClashKvEntry(allocator, &proxy.xhttp_download.headers, key, value);
            return;
        },
        .xhttp_download_reality_opts => {
            proxy.xhttp_download.present = true;
            proxy.xhttp_download.reality_opts_present = true;
            if (stringEqualsIgnoreCase(key, "public-key")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.reality_public_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "short-id")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.reality_short_id, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "spider-x")) {
                setOwnedOptionalString(allocator, &proxy.xhttp_download.reality_spider_x, value);
                return;
            }
        },
        .xhttp_download_reuse => {
            proxy.xhttp_download.present = true;
            if (assignClashXhttpReuseField(allocator, &proxy.xhttp_download.reuse, key, value)) return;
        },
        .reality_opts => {
            if (stringEqualsIgnoreCase(key, "public-key")) {
                setOwnedOptionalString(allocator, &proxy.reality_public_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "short-id")) {
                setOwnedOptionalString(allocator, &proxy.reality_short_id, value);
                return;
            }
        },
        .alpn_list => {
            try appendClashProxyAlpn(allocator, proxy, value);
            allocator.free(value);
            return;
        },
        .xhttp_download_alpn_list => {
            proxy.xhttp_download.present = true;
            try appendAlpnToSlot(allocator, &proxy.xhttp_download.alpn, value);
            allocator.free(value);
            return;
        },
        .ss_opts => {
            if (stringEqualsIgnoreCase(key, "enabled")) {
                proxy.ss_opts_enabled = yamlScalarBool(value);
                allocator.free(value);
                return;
            }
        },
        .wg_peers_list => {
            if (stringEqualsIgnoreCase(key, "server")) {
                setOwnedOptionalString(allocator, &proxy.wg_peer_server, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "port")) {
                setOwnedOptionalString(allocator, &proxy.wg_peer_port, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "public-key") or stringEqualsIgnoreCase(key, "publicKey")) {
                setOwnedOptionalString(allocator, &proxy.wg_peer_public_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "pre-shared-key") or stringEqualsIgnoreCase(key, "preshared-key") or stringEqualsIgnoreCase(key, "preSharedKey") or stringEqualsIgnoreCase(key, "psk")) {
                setOwnedOptionalString(allocator, &proxy.wg_peer_preshared_key, value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "reserved")) {
                allocator.free(value);
                try appendYamlListOrScalarToSlot(allocator, &proxy.wg_peer_reserved, raw_value);
                return;
            }
            if (stringEqualsIgnoreCase(key, "allowed-ips") or stringEqualsIgnoreCase(key, "allowedIPs")) {
                allocator.free(value);
                try appendYamlListOrScalarToSlot(allocator, &proxy.wg_peer_allowed_ips, raw_value);
                return;
            }
        },
        .h2_host_list, .http_path_list, .http_host_list, .wg_reserved_list, .wg_dns_list, .wg_allowed_ips_list, .wg_peer_reserved_list, .wg_peer_allowed_ips_list, .ignored => {},
    }

    allocator.free(value);
}

fn stripSsrCompatibleSuffix(text: []const u8) []const u8 {
    if (std.mem.endsWith(u8, text, "_compatible")) {
        return text[0 .. text.len - "_compatible".len];
    }
    return text;
}

fn writeJsonIntOrStringField(writer: anytype, first: *bool, key: []const u8, raw_value: ?[]const u8) !void {
    const raw = raw_value orelse return;
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return;
    try jsonFieldSeparator(writer, first);
    try writeJsonString(writer, key);
    try writer.writeByte(':');
    if (std.fmt.parseInt(i64, trimmed, 10)) |num| {
        try writer.print("{d}", .{num});
    } else |_| {
        try writeJsonString(writer, trimmed);
    }
}

fn writeClashXhttpHeadersField(writer: anytype, first: *bool, entries: []const ClashKvEntry) !void {
    if (entries.len == 0) return;
    try jsonFieldSeparator(writer, first);
    try writer.writeAll("\"headers\":{");
    var hfirst = true;
    for (entries) |entry| {
        try jsonFieldString(writer, &hfirst, entry.key, entry.value);
    }
    try writer.writeByte('}');
}

fn writeClashXhttpReuseField(writer: anytype, first: *bool, reuse: ClashXhttpReuse) !void {
    if (!reuse.hasAny()) return;
    try jsonFieldSeparator(writer, first);
    try writer.writeAll("\"xmux\":{");
    var xfirst = true;
    try writeJsonIntOrStringField(writer, &xfirst, "maxConcurrency", reuse.max_concurrency);
    try writeJsonIntOrStringField(writer, &xfirst, "maxConnections", reuse.max_connections);
    try writeJsonIntOrStringField(writer, &xfirst, "cMaxReuseTimes", reuse.c_max_reuse_times);
    try writeJsonIntOrStringField(writer, &xfirst, "hMaxRequestTimes", reuse.h_max_request_times);
    try writeJsonIntOrStringField(writer, &xfirst, "hMaxReusableSecs", reuse.h_max_reusable_secs);
    try writeJsonIntOrStringField(writer, &xfirst, "hKeepAlivePeriod", reuse.h_keep_alive_period);
    try writer.writeByte('}');
}

fn writeAlpnArrayField(writer: anytype, first: *bool, raw_alpn: ?[]const u8) !void {
    const alpn = raw_alpn orelse return;
    var has_item = false;
    var probe = std.mem.splitScalar(u8, alpn, ',');
    while (probe.next()) |part| {
        if (std.mem.trim(u8, part, " \t").len > 0) {
            has_item = true;
            break;
        }
    }
    if (!has_item) return;
    try jsonFieldSeparator(writer, first);
    try writer.writeAll("\"alpn\":[");
    var afirst = true;
    var it = std.mem.splitScalar(u8, alpn, ',');
    while (it.next()) |part| {
        const clean = std.mem.trim(u8, part, " \t");
        if (clean.len == 0) continue;
        if (!afirst) try writer.writeByte(',');
        afirst = false;
        try writeJsonString(writer, clean);
    }
    try writer.writeByte(']');
}

fn buildClashXhttpExtraAlloc(allocator: std.mem.Allocator, proxy: ClashProxy, options: Options) !?[]u8 {
    const dl = proxy.xhttp_download;
    const has_extra = dl.present or
        proxy.xhttp_headers.items.len > 0 or
        proxy.xhttp_no_grpc_header != null or
        proxy.xhttp_x_padding_bytes != null or
        proxy.xhttp_sc_max_each_post_bytes != null or
        proxy.xhttp_sc_min_posts_interval_ms != null or
        proxy.xhttp_reuse.hasAny();
    if (!has_extra) return null;

    var buf = std.ArrayList(u8){};
    defer buf.deinit(allocator);
    const writer = buf.writer(allocator);

    try writer.writeByte('{');
    var first = true;
    try writeClashXhttpHeadersField(writer, &first, proxy.xhttp_headers.items);
    if (proxy.xhttp_no_grpc_header) |v| {
        try jsonFieldOptionalBool(writer, &first, "noGRPCHeader", v);
    }
    try jsonFieldMaybeString(writer, &first, "xPaddingBytes", proxy.xhttp_x_padding_bytes);
    try writeJsonIntOrStringField(writer, &first, "scMaxEachPostBytes", proxy.xhttp_sc_max_each_post_bytes);
    try writeJsonIntOrStringField(writer, &first, "scMinPostsIntervalMs", proxy.xhttp_sc_min_posts_interval_ms);
    try writeClashXhttpReuseField(writer, &first, proxy.xhttp_reuse);

    if (dl.present) {
        const dl_server = dl.server orelse proxy.server orelse "";
        const dl_port_text = dl.port_text orelse proxy.port_text orelse "443";
        const dl_port = std.fmt.parseInt(u16, dl_port_text, 10) catch return error.InvalidUri;
        if (dl_server.len == 0 or dl_port == 0) return error.InvalidUri;

        const dl_tls_enabled = dl.tls orelse (proxy.tls orelse false);
        const dl_is_reality = if (dl.reality_opts_present)
            dl.reality_public_key != null
        else
            (dl_tls_enabled and proxy.reality_public_key != null);
        const dl_is_tls = !dl_is_reality and dl_tls_enabled;
        const dl_security: []const u8 = if (dl_is_reality) "reality" else if (dl_is_tls) "tls" else "none";

        try jsonFieldSeparator(writer, &first);
        try writer.writeAll("\"downloadSettings\":{");
        var dfirst = true;
        try jsonFieldString(writer, &dfirst, "address", dl_server);
        try jsonFieldSeparator(writer, &dfirst);
        try writer.print("\"port\":{d}", .{dl_port});
        try jsonFieldString(writer, &dfirst, "network", "xhttp");
        try jsonFieldString(writer, &dfirst, "security", dl_security);

        if (dl_is_reality) {
            const r_sni = dl.sni orelse proxy.sni;
            const r_fp = dl.fingerprint orelse proxy.fingerprint;
            const r_pk = if (dl.reality_opts_present) dl.reality_public_key else proxy.reality_public_key;
            const r_sid = if (dl.reality_opts_present) dl.reality_short_id else proxy.reality_short_id;
            try jsonFieldSeparator(writer, &dfirst);
            try writer.writeAll("\"realitySettings\":{");
            var rfirst = true;
            try jsonFieldMaybeString(writer, &rfirst, "serverName", r_sni);
            try jsonFieldMaybeString(writer, &rfirst, "fingerprint", r_fp);
            try jsonFieldMaybeString(writer, &rfirst, "publicKey", r_pk);
            try jsonFieldMaybeString(writer, &rfirst, "shortId", r_sid);
            try jsonFieldMaybeString(writer, &rfirst, "spiderX", dl.reality_spider_x);
            try writer.writeByte('}');
        } else if (dl_is_tls) {
            const t_sni = dl.sni orelse proxy.sni;
            const t_fp = dl.fingerprint orelse proxy.fingerprint;
            const t_alpn = dl.alpn orelse proxy.alpn;
            const raw_dl_ai: ?bool = if (dl.cert_fingerprint != null)
                true
            else if (dl.skip_cert_verify != null)
                dl.skip_cert_verify
            else if (proxy.cert_fingerprint != null)
                true
            else
                proxy.skip_cert_verify;
            const dl_ai = if (options.force_secure)
                false
            else
                (raw_dl_ai orelse false);

            var tls_buf = std.ArrayList(u8){};
            defer tls_buf.deinit(allocator);
            const tw = tls_buf.writer(allocator);
            var tfirst = true;
            try jsonFieldMaybeString(tw, &tfirst, "serverName", t_sni);
            try jsonFieldMaybeString(tw, &tfirst, "fingerprint", t_fp);
            try writeAlpnArrayField(tw, &tfirst, t_alpn);
            if (dl_ai) {
                try jsonFieldOptionalBool(tw, &tfirst, "allowInsecure", true);
            }
            if (tls_buf.items.len > 0) {
                try jsonFieldSeparator(writer, &dfirst);
                try writer.writeAll("\"tlsSettings\":{");
                try writer.writeAll(tls_buf.items);
                try writer.writeByte('}');
            }
        }

        const x_path = dl.path orelse proxy.xhttp_path;
        const x_host = dl.host orelse proxy.xhttp_host;
        var xh_buf = std.ArrayList(u8){};
        defer xh_buf.deinit(allocator);
        const xw = xh_buf.writer(allocator);
        var xhfirst = true;
        try jsonFieldMaybeString(xw, &xhfirst, "path", x_path);
        try jsonFieldMaybeString(xw, &xhfirst, "host", x_host);
        try writeClashXhttpHeadersField(xw, &xhfirst, dl.headers.items);
        if (dl.no_grpc_header) |v| {
            try jsonFieldOptionalBool(xw, &xhfirst, "noGRPCHeader", v);
        }
        try jsonFieldMaybeString(xw, &xhfirst, "xPaddingBytes", dl.x_padding_bytes);
        try writeClashXhttpReuseField(xw, &xhfirst, dl.reuse);
        if (xh_buf.items.len > 0) {
            try jsonFieldSeparator(writer, &dfirst);
            try writer.writeAll("\"xhttpSettings\":{");
            try writer.writeAll(xh_buf.items);
            try writer.writeByte('}');
        }

        try writer.writeByte('}');
    }

    try writer.writeByte('}');
    if (buf.items.len <= 2) return null;
    return try buf.toOwnedSlice(allocator);
}

fn applyClashTransportFields(allocator: std.mem.Allocator, proxy: ClashProxy, options: Options, node: *NormalizedNode) !void {
    const raw_net = proxy.network orelse "tcp";
    if (stringEqualsIgnoreCase(raw_net, "tcp") or stringEqualsIgnoreCase(raw_net, "raw")) {
        node.network = try allocator.dupe(u8, "tcp");
        if (proxy.http_path != null or proxy.http_host != null) {
            node.protocol = try allocator.dupe(u8, "http");
            if (proxy.http_path) |v| node.path = try allocator.dupe(u8, v);
            if (proxy.http_host) |v| node.host = try allocator.dupe(u8, v);
        }
    } else if (stringEqualsIgnoreCase(raw_net, "http")) {
        node.network = try allocator.dupe(u8, "tcp");
        node.protocol = try allocator.dupe(u8, "http");
        if (proxy.http_path) |v| node.path = try allocator.dupe(u8, v);
        if (proxy.http_host) |v| node.host = try allocator.dupe(u8, v);
    } else if (stringEqualsIgnoreCase(raw_net, "ws")) {
        node.network = try allocator.dupe(u8, "ws");
        if (proxy.ws_path) |v| node.path = try allocator.dupe(u8, v);
        if (proxy.ws_host) |v| node.host = try allocator.dupe(u8, v);
    } else if (stringEqualsIgnoreCase(raw_net, "grpc")) {
        node.network = try allocator.dupe(u8, "grpc");
        if (proxy.grpc_service_name) |v| node.path = try allocator.dupe(u8, v);
    } else if (stringEqualsIgnoreCase(raw_net, "h2")) {
        node.network = try allocator.dupe(u8, "h2");
        if (proxy.h2_path) |v| node.path = try allocator.dupe(u8, v);
        if (proxy.h2_host) |v| node.host = try allocator.dupe(u8, v);
    } else if (stringEqualsIgnoreCase(raw_net, "xhttp") or stringEqualsIgnoreCase(raw_net, "splithttp")) {
        node.network = try allocator.dupe(u8, "xhttp");
        if (proxy.xhttp_path) |v| node.path = try allocator.dupe(u8, v);
        if (proxy.xhttp_host) |v| node.host = try allocator.dupe(u8, v);
        if (proxy.xhttp_mode) |v| node.transport_mode = try allocator.dupe(u8, v);
        if (try buildClashXhttpExtraAlloc(allocator, proxy, options)) |extra_json| {
            node.xhttp_extra = extra_json;
        }
    } else {
        return error.UnsupportedScheme;
    }
}

fn clashProxyToNormalizedNode(allocator: std.mem.Allocator, proxy: ClashProxy, options: Options) !NormalizedNode {
    const proxy_type = proxy.proxy_type orelse return error.InvalidUri;

    if (stringEqualsIgnoreCase(proxy_type, "wireguard")) {
        const wg_server = proxy.server orelse proxy.wg_peer_server orelse return error.InvalidUri;
        if (wg_server.len == 0) return error.InvalidUri;
        const wg_port_text = proxy.port_text orelse proxy.wg_peer_port orelse return error.InvalidUri;
        const wg_port = try parsePort(wg_port_text);
        const secret_key = proxy.wg_private_key orelse return error.InvalidUri;
        const public_key = proxy.wg_public_key orelse proxy.wg_peer_public_key orelse return error.InvalidUri;
        if (secret_key.len == 0 or public_key.len == 0) return error.InvalidUri;
        const wg_name = proxy.name orelse wg_server;

        var node = try baseNode(allocator, "wireguard", wg_name, wg_server, wg_port, options);
        errdefer node.deinit(allocator);
        node.wg_secret_key = try allocator.dupe(u8, secret_key);
        node.wg_public_key = try allocator.dupe(u8, public_key);
        if (proxy.wg_preshared_key orelse proxy.wg_peer_preshared_key) |psk| {
            if (psk.len > 0) node.wg_preshared_key = try allocator.dupe(u8, psk);
        }
        node.wg_address = try combineWireGuardAddressesAlloc(allocator, proxy.ip, proxy.wg_ipv6);
        if (proxy.wg_reserved orelse proxy.wg_peer_reserved) |raw_res| {
            if (raw_res.len > 0) node.wg_reserved = try parseWireGuardReservedCanonicalAlloc(allocator, raw_res);
        }
        if (proxy.mtu) |raw_mtu| {
            if (raw_mtu.len > 0) node.wg_mtu = try parseWireGuardMtu(raw_mtu);
        }
        if (proxy.wg_keepalive) |raw_ka| {
            if (raw_ka.len > 0) node.wg_keepalive = try parseWireGuardKeepAlive(raw_ka);
        }
        if (proxy.wg_allowed_ips orelse proxy.wg_peer_allowed_ips) |aips| {
            if (aips.len > 0) node.wg_allowed_ips = try allocator.dupe(u8, aips);
        }
        if (proxy.wg_dns) |dns| {
            if (dns.len > 0) node.wg_remote_dns = try allocator.dupe(u8, dns);
        }
        return node;
    }

    const server = proxy.server orelse return error.InvalidUri;
    if (server.len == 0) return error.InvalidUri;
    const name = proxy.name orelse server;

    if (stringEqualsIgnoreCase(proxy_type, "hysteria2") or stringEqualsIgnoreCase(proxy_type, "hy2")) {
        const password = proxy.password orelse return error.InvalidUri;
        if (password.len == 0) return error.InvalidUri;
        const raw_ports = if (proxy.ports) |v| (if (v.len > 0) v else (proxy.port_text orelse "443")) else (proxy.port_text orelse "443");
        const ports = try normalizeHy2Ports(allocator, raw_ports);
        errdefer allocator.free(ports);
        const first_port_text = ports[0 .. std.mem.indexOfAny(u8, ports, ",-") orelse ports.len];
        const first_port = try parsePort(first_port_text);
        var node = try baseNode(allocator, "hysteria2", name, server, first_port, options);
        errdefer node.deinit(allocator);
        node.password = try allocator.dupe(u8, password);
        node.hy2_ports = ports;
        if (proxy.hop_interval) |raw_iv| {
            if (raw_iv.len > 0) {
                const iv_text = if (std.mem.endsWith(u8, raw_iv, "s")) raw_iv[0 .. raw_iv.len - 1] else raw_iv;
                if (iv_text.len > 0 and std.mem.trim(u8, iv_text, "0123456789").len == 0) {
                    const iv = std.fmt.parseInt(u31, iv_text, 10) catch return error.InvalidUri;
                    if (iv >= 5) node.hy2_hop_interval = iv;
                }
            }
        }
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.obfs) |v| node.obfs = try allocator.dupe(u8, v);
        if (proxy.obfs_password) |v| node.obfs_password = try allocator.dupe(u8, v);
        if (proxy.cert_fingerprint) |v| node.public_key = try allocator.dupe(u8, v);
        if (proxy.alpn) |v| node.alpn = try allocator.dupe(u8, v);
        if (proxy.skip_cert_verify) |v| node.allow_insecure = v;
        if (proxy.tfo) |v| node.tfo = v;
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "mieru")) {
        const username = proxy.username orelse return error.InvalidUri;
        const password = proxy.password orelse return error.InvalidUri;
        if (username.len == 0 or username.len > 64 or password.len == 0 or password.len > 64) return error.InvalidUri;
        const transport = try normalizeMieruTransport(proxy.transport orelse "TCP");
        const parsed_port = if (proxy.port_range) |pr| blk: {
            if (pr.len > 0) break :blk try parseMieruPortOrRange(allocator, pr);
            const pt = proxy.port_text orelse return error.InvalidUri;
            break :blk try parseMieruPortOrRange(allocator, pt);
        } else blk: {
            const pt = proxy.port_text orelse return error.InvalidUri;
            break :blk try parseMieruPortOrRange(allocator, pt);
        };
        errdefer if (parsed_port.range) |r| allocator.free(r);

        var node = try baseNode(allocator, "mieru", name, server, parsed_port.first_port, options);
        errdefer node.deinit(allocator);
        node.username = try allocator.dupe(u8, username);
        node.password = try allocator.dupe(u8, password);
        node.mieru_transport = try allocator.dupe(u8, transport);
        node.mieru_port_range = parsed_port.range;
        if (proxy.multiplexing) |m| {
            if (m.len > 0) node.mieru_mux = try allocator.dupe(u8, try normalizeMieruMux(m));
        }
        if (proxy.handshake_mode) |h| {
            if (h.len > 0) node.mieru_handshake = try allocator.dupe(u8, try normalizeMieruHandshake(h));
        }
        if (proxy.mtu) |raw_mtu| {
            if (raw_mtu.len > 0) node.mieru_mtu = try parseMieruMtu(raw_mtu);
        }
        if (proxy.traffic_pattern) |tp| {
            if (tp.len > 0) node.mieru_tp = try allocator.dupe(u8, tp);
        }
        return node;
    }

    const port_text = proxy.port_text orelse return error.InvalidUri;
    const port = std.fmt.parseInt(u16, port_text, 10) catch return error.InvalidUri;
    if (port == 0) return error.InvalidUri;

    if (stringEqualsIgnoreCase(proxy_type, "ss")) {
        const method = proxy.cipher orelse return error.InvalidUri;
        const password = proxy.password orelse return error.InvalidUri;
        if (proxy.plugin) |plugin| {
            if (!stringEqualsIgnoreCase(plugin, "obfs") and !stringEqualsIgnoreCase(plugin, "obfs-local")) {
                return error.UnsupportedScheme;
            }
        }
        var node = try baseNode(allocator, "ss", name, server, port, options);
        errdefer node.deinit(allocator);
        node.method = try allocator.dupe(u8, method);
        node.password = try allocator.dupe(u8, password);
        if (proxy.plugin_mode) |v| node.obfs = try allocator.dupe(u8, v);
        if (proxy.plugin_host) |v| node.obfs_host = try allocator.dupe(u8, v);
        node.tfo = proxy.tfo;
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "ssr")) {
        const method = proxy.cipher orelse return error.InvalidUri;
        const password = proxy.password orelse return error.InvalidUri;
        const protocol = proxy.protocol orelse return error.InvalidUri;
        const obfs = proxy.obfs orelse return error.InvalidUri;
        var node = try baseNode(allocator, "ssr", name, server, port, options);
        errdefer node.deinit(allocator);
        node.method = try allocator.dupe(u8, method);
        node.password = try base64EncodeAlloc(allocator, password);
        node.protocol = try allocator.dupe(u8, stripSsrCompatibleSuffix(protocol));
        node.obfs = try allocator.dupe(u8, stripSsrCompatibleSuffix(obfs));
        if (proxy.protocol_param) |v| {
            if (v.len > 0) node.protocol_param = try allocator.dupe(u8, v);
        }
        if (proxy.obfs_param) |v| {
            if (v.len > 0) node.obfs_host = try allocator.dupe(u8, v);
        }
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "vmess")) {
        const uuid = proxy.uuid orelse return error.InvalidUri;
        if (uuid.len == 0) return error.InvalidUri;
        var node = try baseNode(allocator, "vmess", name, server, port, options);
        errdefer node.deinit(allocator);
        node.uuid = try allocator.dupe(u8, uuid);
        node.method = try allocator.dupe(u8, proxy.cipher orelse "auto");
        node.protocol_param = try allocator.dupe(u8, proxy.alter_id orelse "0");
        try applyClashTransportFields(allocator, proxy, options, &node);
        node.security = try allocator.dupe(u8, if (proxy.tls orelse false) "tls" else "none");
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.fingerprint) |v| node.fingerprint = try allocator.dupe(u8, v);
        if (proxy.alpn) |v| node.alpn = try allocator.dupe(u8, v);
        if (proxy.cert_fingerprint != null) {
            node.allow_insecure = true;
        } else if (proxy.skip_cert_verify) |v| {
            node.allow_insecure = v;
        }
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "vless")) {
        const uuid = proxy.uuid orelse return error.InvalidUri;
        if (uuid.len == 0) return error.InvalidUri;
        var node = try baseNode(allocator, "vless", name, server, port, options);
        errdefer node.deinit(allocator);
        node.uuid = try allocator.dupe(u8, uuid);
        node.method = try allocator.dupe(u8, proxy.encryption orelse "none");
        if (proxy.flow) |v| {
            if (v.len > 0) node.flow = try allocator.dupe(u8, v);
        }
        try applyClashTransportFields(allocator, proxy, options, &node);
        if (proxy.reality_public_key) |pk| {
            node.security = try allocator.dupe(u8, "reality");
            node.public_key = try allocator.dupe(u8, pk);
            if (proxy.reality_short_id) |sid| node.short_id = try allocator.dupe(u8, sid);
        } else if (proxy.tls orelse false) {
            node.security = try allocator.dupe(u8, "tls");
        } else {
            node.security = try allocator.dupe(u8, "none");
        }
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.fingerprint) |v| node.fingerprint = try allocator.dupe(u8, v);
        if (proxy.alpn) |v| node.alpn = try allocator.dupe(u8, v);
        if (proxy.cert_fingerprint != null) {
            node.allow_insecure = true;
        } else if (proxy.skip_cert_verify) |v| {
            node.allow_insecure = v;
        }
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "trojan")) {
        const password = proxy.password orelse return error.InvalidUri;
        if (proxy.ss_opts_enabled != null and proxy.ss_opts_enabled.?) return error.UnsupportedScheme;
        if (proxy.network) |network| {
            if (!stringEqualsIgnoreCase(network, "tcp") and !stringEqualsIgnoreCase(network, "raw") and !stringEqualsIgnoreCase(network, "ws")) {
                return error.UnsupportedScheme;
            }
        }
        var node = try baseNode(allocator, "trojan", name, server, port, options);
        errdefer node.deinit(allocator);
        node.password = try allocator.dupe(u8, password);
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.fingerprint) |v| node.fingerprint = try allocator.dupe(u8, v);
        if (proxy.alpn) |v| node.alpn = try allocator.dupe(u8, v);
        if (proxy.cert_fingerprint != null) {
            node.allow_insecure = true;
        } else if (proxy.skip_cert_verify) |v| {
            node.allow_insecure = v;
        }
        if (proxy.tfo) |v| node.tfo = v;
        if (proxy.network) |network| {
            if (!stringEqualsIgnoreCase(network, "tcp") and !stringEqualsIgnoreCase(network, "raw")) {
                node.network = try allocator.dupe(u8, network);
            }
        }
        if (proxy.ws_path) |v| node.path = try allocator.dupe(u8, v);
        if (proxy.ws_host) |v| node.host = try allocator.dupe(u8, v);
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "tuic")) {
        const uuid = proxy.uuid orelse return error.InvalidUri;
        const password = proxy.password orelse return error.InvalidUri;
        if (uuid.len == 0 or password.len == 0) return error.InvalidUri;
        var node = try baseNode(allocator, "tuic", name, server, port, options);
        errdefer node.deinit(allocator);
        node.uuid = try allocator.dupe(u8, uuid);
        node.password = try allocator.dupe(u8, password);
        if (proxy.ip) |v| node.host = try allocator.dupe(u8, v);
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.alpn) |v| node.alpn = try allocator.dupe(u8, v);
        if (proxy.congestion_control) |v| {
            const lower = try asciiLowerAlloc(allocator, v);
            errdefer allocator.free(lower);
            if (!std.mem.eql(u8, lower, "cubic") and !std.mem.eql(u8, lower, "new_reno") and !std.mem.eql(u8, lower, "bbr")) return error.InvalidUri;
            node.congestion_control = lower;
        }
        if (proxy.udp_relay_mode) |v| {
            const lower = try asciiLowerAlloc(allocator, v);
            errdefer allocator.free(lower);
            if (!std.mem.eql(u8, lower, "native") and !std.mem.eql(u8, lower, "quic")) return error.InvalidUri;
            node.udp_relay_mode = lower;
        }
        if (proxy.disable_sni) |v| node.disable_sni = v;
        if (proxy.zero_rtt_handshake) |v| node.zero_rtt_handshake = v;
        if (proxy.cert_fingerprint != null) {
            node.allow_insecure = true;
        } else if (proxy.skip_cert_verify) |v| {
            node.allow_insecure = v;
        }
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "anytls")) {
        const password = proxy.password orelse return error.InvalidUri;
        var node = try baseNode(allocator, "anytls", name, server, port, options);
        errdefer node.deinit(allocator);
        if (proxy.invalid_anytls_option) return error.InvalidUri;
        if (proxy.anytls_options.present()) node.anytls_options = proxy.anytls_options;
        node.password = try allocator.dupe(u8, password);
        if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
        if (proxy.cert_fingerprint) |v| node.public_key = try allocator.dupe(u8, v);
        if (proxy.skip_cert_verify) |v| node.allow_insecure = v;
        return node;
    }

    if (stringEqualsIgnoreCase(proxy_type, "socks5") or stringEqualsIgnoreCase(proxy_type, "socks")) {
        var node = try baseNode(allocator, "socks5", name, server, port, options);
        errdefer node.deinit(allocator);
        if (proxy.username) |v| {
            if (v.len > 0) node.username = try allocator.dupe(u8, v);
        }
        if (proxy.password) |v| {
            if (v.len > 0) node.password = try allocator.dupe(u8, v);
        }
        if (proxy.tls) |is_tls| {
            if (is_tls) {
                node.security = try allocator.dupe(u8, "tls");
                if (proxy.sni) |v| node.sni = try allocator.dupe(u8, v);
                if (proxy.cert_fingerprint != null) {
                    node.allow_insecure = true;
                } else if (proxy.skip_cert_verify) |v| {
                    node.allow_insecure = v;
                }
            }
        }
        return node;
    }

    return error.UnsupportedScheme;
}

fn looksLikeCertPinFingerprint(value: []const u8) bool {
    var hex_count: usize = 0;
    for (value) |ch| {
        if (ch == ':' or ch == ' ' or ch == '\t' or ch == '-') continue;
        if (std.ascii.isHex(ch)) {
            hex_count += 1;
        } else {
            return false;
        }
    }
    return hex_count >= 32;
}

fn parseLine(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const scheme = detectScheme(line) orelse return error.UnsupportedScheme;
    if (std.ascii.eqlIgnoreCase(scheme, "ss")) return parseSs(allocator, line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "ssr")) return parseSsr(allocator, line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "vmess")) {
        const body = try requireBody(line, "vmess");
        const parts = splitFragment(body);
        const query_main = splitQuery(parts.before);
        if (query_main.query.len > 0 and looksLikeBase64(query_main.before)) {
            if (try maybeDecodeBase64Lossy(allocator, query_main.before)) |decoded| {
                defer allocator.free(decoded);
                if (std.mem.indexOfScalar(u8, decoded, '@') != null) {
                    return parseVmessUriEncoded(allocator, line, options);
                }
            }
        }
        if (std.mem.indexOfScalar(u8, parts.before, '@') != null or std.mem.indexOfScalar(u8, parts.before, '?') != null) {
            return parseVlessLike(allocator, "vmess", line, options);
        }
        return parseVmess(allocator, line, options);
    }
    if (std.ascii.eqlIgnoreCase(scheme, "vless")) return parseVlessLike(allocator, "vless", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "trojan")) return parseTrojan(allocator, line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "naive+https")) return parseNaive(allocator, "naive+https", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "naive+quic")) return parseNaive(allocator, "naive+quic", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "tuic")) return parseTuic(allocator, line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "hy2")) return parseHy2(allocator, "hy2", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "hysteria2")) return parseHy2(allocator, "hysteria2", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "anytls")) return parseAnyTls(allocator, line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "socks5")) return parseSocks5(allocator, "socks5", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "socks")) return parseSocks5(allocator, "socks", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "mierus")) return parseMieruSingle(allocator, "mierus", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "mieru")) return parseMieruSingle(allocator, "mieru", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "wireguard")) return parseWireGuard(allocator, "wireguard", line, options);
    if (std.ascii.eqlIgnoreCase(scheme, "wg")) return parseWireGuard(allocator, "wg", line, options);
    return error.UnsupportedScheme;
}

fn parseSs(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    var body = try requireBody(line, "ss");
    const remark = try fragmentOrDefault(allocator, line, "");
    defer allocator.free(remark);
    var inner_remark: ?[]u8 = null;
    defer if (inner_remark) |value| allocator.free(value);

    var plugin_value: ?[]u8 = null;
    defer if (plugin_value) |v| allocator.free(v);

    body = splitFragment(body).before;
    const query_split = splitSsQuery(body);
    body = query_split.before;
    if (query_split.query.len > 0) {
        plugin_value = try queryValueAlloc(allocator, query_split.query, "plugin");
    }

    const decoded_candidate_raw = extractSsUserinfoCandidate(body);
    const decoded_candidate_pct = if (std.mem.indexOfScalar(u8, decoded_candidate_raw, '%') != null)
        try percentDecodeLenientAlloc(allocator, decoded_candidate_raw)
    else
        null;
    defer if (decoded_candidate_pct) |buf| allocator.free(buf);
    const decoded_candidate = decoded_candidate_pct orelse decoded_candidate_raw;
    const main_decoded = try maybeDecodeBase64Lossy(allocator, decoded_candidate);
    defer if (main_decoded) |buf| allocator.free(buf);

    var method: []const u8 = "";
    var password: []const u8 = "";
    var hostport: []const u8 = "";

    const outer_at = std.mem.lastIndexOfScalar(u8, body, '@');
    if (main_decoded) |decoded| {
        if (outer_at) |at| {
            const mp = std.mem.indexOfScalar(u8, decoded, ':') orelse return error.InvalidUri;
            method = decoded[0..mp];
            password = decoded[mp + 1 ..];
            hostport = body[at + 1 ..];
        } else {
            const decoded_parts = splitFragment(decoded);
            if (remark.len == 0 and decoded_parts.fragment.len > 0) {
                inner_remark = try sanitizeSsRemarkAlloc(allocator, decoded_parts.fragment);
            }
            const at = std.mem.lastIndexOfScalar(u8, decoded_parts.before, '@') orelse return error.InvalidUri;
            const userinfo = decoded_parts.before[0..at];
            hostport = decoded_parts.before[at + 1 ..];
            const mp = std.mem.indexOfScalar(u8, userinfo, ':') orelse return error.InvalidUri;
            method = userinfo[0..mp];
            password = userinfo[mp + 1 ..];
        }
    } else {
        const at = outer_at orelse return error.InvalidUri;
        const userinfo = decoded_candidate;
        const mp = std.mem.indexOfScalar(u8, userinfo, ':') orelse return error.InvalidUri;
        method = userinfo[0..mp];
        password = userinfo[mp + 1 ..];
        hostport = body[at + 1 ..];
    }
    hostport = std.mem.trimRight(u8, hostport, "/");

    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);

    const final_name = if (remark.len > 0)
        remark
    else if (inner_remark) |value|
        if (value.len > 0) value else hp.host
    else
        hp.host;
    const raw_group = try queryValueAlloc(allocator, query_split.query, "group");
    defer if (raw_group) |v| allocator.free(v);
    const group = if (raw_group) |v| try normalizeOptionalGroupAlloc(allocator, v, true) else null;
    defer if (group) |v| allocator.free(v);

    var node_options = options;
    if (group) |g| node_options.group = g;
    var node = try baseNode(allocator, "ss", final_name, hp.host, hp.port, node_options);
    errdefer node.deinit(allocator);
    node.method = try allocator.dupe(u8, method);
    node.password = try allocator.dupe(u8, password);
    if (plugin_value) |plugin_raw| {
        node.protocol = try allocator.dupe(u8, "plugin");
        if (std.mem.indexOf(u8, plugin_raw, "obfs=")) |_| {
            if (extractPluginField(allocator, plugin_raw, "obfs")) |v| node.obfs = v;
            if (extractPluginField(allocator, plugin_raw, "obfs-host")) |v| node.obfs_host = v;
        } else {
            node.obfs = try allocator.dupe(u8, plugin_raw);
        }
    }
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseSsr(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "ssr");
    const decoded = try decodeBase64SmartAlloc(allocator, body);
    defer allocator.free(decoded);

    const slash = std.mem.indexOf(u8, decoded, "/?") orelse return error.InvalidUri;
    const head = decoded[0..slash];
    const query = decoded[slash + 2 ..];

    var fields = std.mem.splitScalar(u8, head, ':');
    const server = fields.next() orelse return error.InvalidUri;
    const port_text = fields.next() orelse return error.InvalidUri;
    const protocol = fields.next() orelse return error.InvalidUri;
    const method = fields.next() orelse return error.InvalidUri;
    const obfs = fields.next() orelse return error.InvalidUri;
    const password = fields.next() orelse return error.InvalidUri;
    const port = try parsePort(port_text);

    const remarks = try decodeOptionalB64QueryValue(allocator, query, "remarks");
    defer if (remarks) |v| allocator.free(v);
    const raw_group = try decodeOptionalB64QueryValue(allocator, query, "group");
    defer if (raw_group) |v| allocator.free(v);
    const group = if (raw_group) |v| try normalizeOptionalGroupAlloc(allocator, v, false) else null;
    defer if (group) |v| allocator.free(v);
    const obfsparam = try decodeOptionalB64QueryValue(allocator, query, "obfsparam");
    defer if (obfsparam) |v| allocator.free(v);
    const protoparam = try decodeOptionalB64QueryValue(allocator, query, "protoparam");
    defer if (protoparam) |v| allocator.free(v);

    const final_name = if (remarks) |v| v else server;
    var node_options = options;
    if (group) |g| node_options.group = g;
    var node = try baseNode(allocator, "ssr", final_name, server, port, node_options);
    errdefer node.deinit(allocator);
    node.protocol = try allocator.dupe(u8, protocol);
    node.method = try allocator.dupe(u8, method);
    node.password = try allocator.dupe(u8, password);
    node.obfs = try allocator.dupe(u8, obfs);
    if (obfsparam) |v| node.obfs_host = try allocator.dupe(u8, v);
    if (protoparam) |v| node.protocol_param = try allocator.dupe(u8, v);
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseVmess(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "vmess");
    const parts = splitFragment(body);
    const decoded = try decodeBase64SmartAlloc(allocator, parts.before);
    defer allocator.free(decoded);

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, decoded, .{});
    defer parsed.deinit();
    const root = parsed.value;
    if (root != .object) return error.InvalidUri;

    const obj = root.object;
    const server = (try jsonObjectTextAlloc(allocator, obj, "add")) orelse return error.InvalidUri;
    defer allocator.free(server);
    const frag_name = if (parts.fragment.len > 0) try percentDecodeLenientAlloc(allocator, parts.fragment) else null;
    defer if (frag_name) |v| allocator.free(v);
    const ps_name = try jsonObjectTextAlloc(allocator, obj, "ps");
    defer if (ps_name) |v| allocator.free(v);
    const remark_name = try jsonObjectTextAlloc(allocator, obj, "remark");
    defer if (remark_name) |v| allocator.free(v);
    const name_slice = if (ps_name != null and ps_name.?.len > 0)
        ps_name.?
    else if (remark_name != null and remark_name.?.len > 0)
        remark_name.?
    else if (frag_name != null and frag_name.?.len > 0)
        frag_name.?
    else
        server;
    const port_text = (try jsonObjectTextAlloc(allocator, obj, "port")) orelse return error.InvalidUri;
    defer allocator.free(port_text);
    const port = try parsePort(std.mem.trim(u8, port_text, " \t\r\n"));

    var node = try baseNode(allocator, "vmess", name_slice, server, port, options);
    errdefer node.deinit(allocator);
    if (try jsonObjectTextAlloc(allocator, obj, "id")) |v| node.uuid = v;
    if (try jsonObjectTextAlloc(allocator, obj, "aid")) |v| node.protocol_param = v;
    if (try jsonObjectTextAlloc(allocator, obj, "scy")) |v| node.method = v;
    if (try jsonObjectTextAlloc(allocator, obj, "net")) |v| {
        defer allocator.free(v);
        const normalized_net = if (std.ascii.eqlIgnoreCase(v, "raw"))
            "tcp"
        else if (std.ascii.eqlIgnoreCase(v, "splithttp"))
            "xhttp"
        else if (std.ascii.eqlIgnoreCase(v, "mkcp"))
            "kcp"
        else if (std.ascii.eqlIgnoreCase(v, "websocket"))
            "ws"
        else
            v;
        node.network = try asciiLowerAlloc(allocator, normalized_net);
    }
    if (try jsonObjectTextAlloc(allocator, obj, "tls")) |v| {
        if (v.len > 0) node.security = v else allocator.free(v);
    }
    if (try jsonObjectTextAlloc(allocator, obj, "host")) |v| node.host = v;
    if (try jsonObjectTextAlloc(allocator, obj, "path")) |v| node.path = v;
    if (try jsonObjectTextAlloc(allocator, obj, "sni")) |v| node.sni = v;
    if (try jsonObjectTextAlloc(allocator, obj, "alpn")) |v| node.alpn = v;
    if (try jsonObjectTextAlloc(allocator, obj, "type")) |v| node.protocol = v;
    if (try jsonObjectTextAlloc(allocator, obj, "verify_cert")) |v| {
        node.allow_insecure = !stringEqualsIgnoreCase(v, "true");
        allocator.free(v);
    }
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseVmessUriEncoded(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "vmess");
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const decoded = try decodeBase64SmartAlloc(allocator, query_main.before);
    defer allocator.free(decoded);
    const at = std.mem.lastIndexOfScalar(u8, decoded, '@') orelse return error.InvalidUri;
    const userinfo = decoded[0..at];
    const hostport = decoded[at + 1 ..];
    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (try queryValueAlloc(allocator, query_main.query, "remark")) |v|
        v
    else if (parts.fragment.len > 0)
        try urlDecodeAlloc(allocator, parts.fragment)
    else
        try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var uuid: []const u8 = userinfo;
    var method: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, userinfo, ':')) |colon| {
        const candidate_method = userinfo[0..colon];
        const candidate_uuid = userinfo[colon + 1 ..];
        if (candidate_uuid.len > 0) {
            uuid = candidate_uuid;
            method = candidate_method;
        }
    }

    var node = try baseNode(allocator, "vmess", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.uuid = try allocator.dupe(u8, uuid);
    if (method) |m| node.method = try allocator.dupe(u8, m);
    if (try queryValueAlloc(allocator, query_main.query, "network")) |v| node.network = v;
    if (node.network == null) {
        if (try queryValueAlloc(allocator, query_main.query, "obfs")) |v| {
            defer allocator.free(v);
            if (stringEqualsIgnoreCase(v, "websocket") or stringEqualsIgnoreCase(v, "ws")) {
                node.network = try allocator.dupe(u8, "ws");
            } else if (stringEqualsIgnoreCase(v, "http")) {
                node.network = try allocator.dupe(u8, "tcp");
                if (node.protocol == null) node.protocol = try allocator.dupe(u8, "http");
            } else if (stringEqualsIgnoreCase(v, "grpc")) {
                node.network = try allocator.dupe(u8, "grpc");
            } else if (stringEqualsIgnoreCase(v, "h2")) {
                node.network = try allocator.dupe(u8, "h2");
            } else if (stringEqualsIgnoreCase(v, "kcp") or stringEqualsIgnoreCase(v, "mkcp")) {
                node.network = try allocator.dupe(u8, "kcp");
            } else if (stringEqualsIgnoreCase(v, "xhttp") or stringEqualsIgnoreCase(v, "splithttp")) {
                node.network = try allocator.dupe(u8, "xhttp");
            } else if (!stringEqualsIgnoreCase(v, "none") and v.len > 0) {
                node.network = try asciiLowerAlloc(allocator, v);
            }
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "type")) |v| {
        if (node.protocol == null) {
            node.protocol = v;
        } else {
            allocator.free(v);
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "wsPath")) |v| node.path = v;
    if (try queryValueAlloc(allocator, query_main.query, "path")) |v| {
        if (node.path == null) {
            node.path = v;
        } else {
            allocator.free(v);
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "host")) |v| node.host = v;
    if (node.host == null) {
        if (try queryValueAlloc(allocator, query_main.query, "obfsParam")) |v| node.host = v;
    }
    if (try queryValueAlloc(allocator, query_main.query, "sni")) |v| node.sni = v;
    if (node.sni == null) {
        if (try queryValueAlloc(allocator, query_main.query, "peer")) |v| node.sni = v;
    }
    if (try queryValueAlloc(allocator, query_main.query, "tls")) |v| {
        if (std.mem.eql(u8, v, "1") or stringEqualsIgnoreCase(v, "tls") or stringEqualsIgnoreCase(v, "true")) {
            allocator.free(v);
            node.security = try allocator.dupe(u8, "tls");
        } else {
            node.security = v;
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "aid")) |v| node.protocol_param = v;
    if (node.protocol_param == null) {
        if (try queryValueAlloc(allocator, query_main.query, "alterId")) |v| node.protocol_param = v;
    }
    if (try queryBoolValue(query_main.query, "allowInsecure")) |v| node.allow_insecure = v;
    if (try queryBoolValue(query_main.query, "insecure")) |v| node.allow_insecure = v;
    if (try queryBoolValue(query_main.query, "skip-cert-verify")) |v| node.allow_insecure = v;
    if (try queryBoolValue(query_main.query, "skip_cert_verify")) |v| node.allow_insecure = v;
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

// Decode the query parameter before validating. Keep its text for lossless URI round trips.
fn xrayQueryObject(allocator: std.mem.Allocator, query: []const u8, key: []const u8) !?[]const u8 {
    var parts = std.mem.splitScalar(u8, query, '&');
    while (parts.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], key)) continue;
        if (eq + 1 == pair.len) return null;
        var value = try percentDecodeLenientAlloc(allocator, pair[eq + 1 ..]);
        errdefer allocator.free(value);
        var trimmed = std.mem.trim(u8, value, " \t\r\n");
        if (trimmed.len == 0 or
            std.ascii.eqlIgnoreCase(trimmed, "null") or
            std.ascii.eqlIgnoreCase(trimmed, "none") or
            std.mem.eql(u8, trimmed, "\"\"") or
            std.mem.eql(u8, trimmed, "''"))
        {
            allocator.free(value);
            return null;
        }
        // Recover double-percent-encoded JSON objects produced by some panels (e.g. %257B...%257D).
        if (trimmed[0] != '{' and trimmed.len >= 3 and std.ascii.startsWithIgnoreCase(trimmed, "%7b")) {
            const decoded2 = try percentDecodeLenientAlloc(allocator, trimmed);
            allocator.free(value);
            value = decoded2;
            trimmed = std.mem.trim(u8, value, " \t\r\n");
        }
        if (trimmed.len == 0 or trimmed[0] != '{' or !try std.json.validate(allocator, trimmed)) return error.InvalidUri;
        // Legacy DBus exports one field per line. Valid JSON strings cannot contain literal CR/LF.
        for (value) |*ch| {
            if (ch.* == '\r' or ch.* == '\n') ch.* = ' ';
        }
        return value;
    }
    return null;
}

fn parseVlessLike(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = query_main.before;
    const at = std.mem.lastIndexOfScalar(u8, authority, '@') orelse return error.InvalidUri;
    const userinfo = authority[0..at];
    var hostport = trimLineNoise(authority[at + 1 ..]);
    if (std.mem.indexOfScalar(u8, hostport, '/')) |slash| {
        hostport = trimLineNoise(hostport[0..slash]);
    }
    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);

    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, scheme, name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.uuid = try percentDecodeLenientAlloc(allocator, userinfo);
    if (query_main.query.len > 0) {
        const query = try std.mem.replaceOwned(u8, allocator, query_main.query, "+", " ");
        defer allocator.free(query);
        if (try queryValueAlloc(allocator, query, "encryption")) |v| node.method = v;
        if (try queryValueAlloc(allocator, query, "type")) |v| {
            defer allocator.free(v);
            const network = if (std.ascii.eqlIgnoreCase(v, "splithttp")) "xhttp" else if (std.ascii.eqlIgnoreCase(v, "raw")) "tcp" else if (std.ascii.eqlIgnoreCase(v, "mkcp")) "kcp" else if (std.ascii.eqlIgnoreCase(v, "websocket")) "ws" else v;
            node.network = try asciiLowerAlloc(allocator, network);
        }
        if (std.mem.eql(u8, node.network orelse "tcp", "xhttp")) node.xhttp_extra = try xrayQueryObject(allocator, query, "extra");
        node.finalmask = try xrayQueryObject(allocator, query, "fm");
        if (try queryValueAlloc(allocator, query, "security")) |v| node.security = v;
        if (try queryValueAlloc(allocator, query, "host")) |v| node.host = v;
        if (try queryValueAlloc(allocator, query, "path")) |v| node.path = v;
        if (try queryValueAlloc(allocator, query, "sni")) |v| node.sni = v;
        if (node.sni == null) {
            if (try queryValueAlloc(allocator, query, "peer")) |v| node.sni = v;
        }
        if (try queryValueAlloc(allocator, query, "flow")) |v| node.flow = v;
        if (try queryValueAlloc(allocator, query, "fp")) |v| node.fingerprint = v;
        if (try queryValueAlloc(allocator, query, "pbk")) |v| node.public_key = v;
        if (try queryValueAlloc(allocator, query, "sid")) |v| node.short_id = v;
        if (try queryValueAlloc(allocator, query, "spx")) |v| node.spider_x = v;
        if (try queryValueAlloc(allocator, query, "alpn")) |v| node.alpn = v;
        if (try queryValueAlloc(allocator, query, "headerType")) |v| node.protocol = v;
        if (try queryBoolValue(query, "allowInsecure")) |v| node.allow_insecure = v;
        if (try queryBoolValue(query, "insecure")) |v| node.allow_insecure = v;
    }
    if (options.include_raw or options.format == .fancyss) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseTrojan(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "trojan");
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = query_main.before;
    const at = std.mem.lastIndexOfScalar(u8, authority, '@') orelse return error.InvalidUri;
    const password = authority[0..at];
    var hostport = trimLineNoise(authority[at + 1 ..]);
    if (std.mem.indexOfScalar(u8, hostport, '/')) |slash| {
        hostport = trimLineNoise(hostport[0..slash]);
    }
    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, "trojan", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.password = try percentDecodeLenientAlloc(allocator, password);
    if (try queryValueAlloc(allocator, query_main.query, "sni")) |v| node.sni = v;
    if (try queryValueAlloc(allocator, query_main.query, "peer")) |v| {
        if (node.sni == null) {
            node.sni = v;
        } else {
            allocator.free(v);
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "type")) |v| node.network = v;
    if (try queryValueAlloc(allocator, query_main.query, "host")) |v| node.host = v;
    if (try queryValueAlloc(allocator, query_main.query, "path")) |v| node.path = v;
    if (try queryValueAlloc(allocator, query_main.query, "security")) |v| node.security = v;
    if (try queryValueAlloc(allocator, query_main.query, "alpn")) |v| node.alpn = v;
    if (try queryBoolValue(query_main.query, "allowInsecure")) |v| node.allow_insecure = v;
    if (try queryBoolValue(query_main.query, "insecure")) |v| node.allow_insecure = v;
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseSocks5(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");
    if (authority.len == 0) return error.InvalidUri;

    var owned_decoded_full: ?[]u8 = null;
    defer if (owned_decoded_full) |v| allocator.free(v);
    var owned_decoded_auth: ?[]u8 = null;
    defer if (owned_decoded_auth) |v| allocator.free(v);
    var owned_unquoted_auth: ?[]u8 = null;
    defer if (owned_unquoted_auth) |v| allocator.free(v);
    var owned_unquoted_full: ?[]u8 = null;
    defer if (owned_unquoted_full) |v| allocator.free(v);

    var user_raw: ?[]const u8 = null;
    var pass_raw: ?[]const u8 = null;
    var auth_already_decoded = false;
    var hostport: []const u8 = authority;

    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        const auth_part = authority[0..at];
        hostport = authority[at + 1 ..];
        if (auth_part.len > 0) {
            if (std.mem.indexOfScalar(u8, auth_part, ':')) |colon| {
                user_raw = auth_part[0..colon];
                pass_raw = auth_part[colon + 1 ..];
            } else {
                const unquoted = try urlDecodeAlloc(allocator, auth_part);
                owned_unquoted_auth = unquoted;
                auth_already_decoded = true;
                if (looksLikeBase64(unquoted)) {
                    if (try maybeDecodeBase64Lossy(allocator, unquoted)) |dec| {
                        if (std.mem.indexOfScalar(u8, dec, ':')) |colon| {
                            owned_decoded_auth = dec;
                            user_raw = dec[0..colon];
                            pass_raw = dec[colon + 1 ..];
                        } else {
                            allocator.free(dec);
                            user_raw = unquoted;
                        }
                    } else {
                        user_raw = unquoted;
                    }
                } else if (std.mem.indexOfScalar(u8, unquoted, ':')) |colon| {
                    user_raw = unquoted[0..colon];
                    pass_raw = unquoted[colon + 1 ..];
                } else {
                    user_raw = unquoted;
                }
            }
        }
    } else {
        const unquoted_full = try urlDecodeAlloc(allocator, authority);
        owned_unquoted_full = unquoted_full;
        if (looksLikeBase64(unquoted_full)) {
            if (try maybeDecodeBase64Lossy(allocator, unquoted_full)) |dec| {
                if (std.mem.lastIndexOfScalar(u8, dec, '@')) |at| {
                    owned_decoded_full = dec;
                    auth_already_decoded = true;
                    const auth_part = dec[0..at];
                    hostport = dec[at + 1 ..];
                    if (std.mem.indexOfScalar(u8, auth_part, ':')) |colon| {
                        user_raw = auth_part[0..colon];
                        pass_raw = auth_part[colon + 1 ..];
                    } else if (auth_part.len > 0) {
                        user_raw = auth_part;
                    }
                } else {
                    allocator.free(dec);
                }
            }
        }
    }

    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, "socks5", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    if (user_raw) |u| {
        if (u.len > 0) {
            node.username = if (auth_already_decoded) try allocator.dupe(u8, u) else try urlDecodeAlloc(allocator, u);
        }
    }
    if (pass_raw) |p| {
        if (p.len > 0) {
            node.password = if (auth_already_decoded) try allocator.dupe(u8, p) else try urlDecodeAlloc(allocator, p);
        }
    }
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn appendCsvTokenToSlot(allocator: std.mem.Allocator, slot: *?[]u8, raw_token: []const u8) !void {
    const unquoted = try yamlUnquoteAlloc(allocator, raw_token);
    defer allocator.free(unquoted);
    const clean = std.mem.trim(u8, unquoted, " \t\r\n");
    if (clean.len == 0) return;
    if (slot.*) |existing| {
        const merged = try std.fmt.allocPrint(allocator, "{s},{s}", .{ existing, clean });
        allocator.free(existing);
        slot.* = merged;
    } else {
        slot.* = try allocator.dupe(u8, clean);
    }
}

fn appendYamlListOrScalarToSlot(allocator: std.mem.Allocator, slot: *?[]u8, raw_value: []const u8) !void {
    const trimmed = std.mem.trim(u8, raw_value, " \t\r\n");
    if (trimmed.len == 0) return;
    const inner = if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']')
        trimmed[1 .. trimmed.len - 1]
    else
        trimmed;
    var it = std.mem.splitScalar(u8, inner, ',');
    while (it.next()) |part| {
        try appendCsvTokenToSlot(allocator, slot, part);
    }
}

fn combineWireGuardAddressesAlloc(allocator: std.mem.Allocator, addr_a: ?[]const u8, addr_b: ?[]const u8) !?[]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const sources = [_]?[]const u8{ addr_a, addr_b };
    for (sources) |src_opt| {
        const src = src_opt orelse continue;
        var it = std.mem.splitScalar(u8, src, ',');
        while (it.next()) |part| {
            const clean = std.mem.trim(u8, part, " \t\r\n");
            if (clean.len == 0) continue;
            if (out.items.len > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, clean);
        }
    }
    if (out.items.len == 0) return null;
    return try out.toOwnedSlice(allocator);
}

fn parseWireGuardMtu(raw: []const u8) !u16 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidUri;
    const mtu = std.fmt.parseInt(u16, trimmed, 10) catch return error.InvalidUri;
    if (mtu < 576) return error.InvalidUri;
    return mtu;
}

fn parseWireGuardKeepAlive(raw: []const u8) !u32 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidUri;
    const ka = std.fmt.parseInt(u32, trimmed, 10) catch return error.InvalidUri;
    if (ka > 65535) return error.InvalidUri;
    return ka;
}

fn parseWireGuardReservedCanonicalAlloc(allocator: std.mem.Allocator, raw: []const u8) !?[]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;

    const inner = if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']')
        trimmed[1 .. trimmed.len - 1]
    else
        trimmed;

    if (std.mem.indexOfScalar(u8, inner, ',') != null) {
        var bytes: [3]u8 = undefined;
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, inner, ',');
        while (it.next()) |part| {
            const p = std.mem.trim(u8, part, " \t\r\n");
            if (p.len == 0) continue;
            if (count >= 3) return error.InvalidUri;
            bytes[count] = std.fmt.parseInt(u8, p, 10) catch return error.InvalidUri;
            count += 1;
        }
        if (count != 3) return error.InvalidUri;
        return try std.fmt.allocPrint(allocator, "{d},{d},{d}", .{ bytes[0], bytes[1], bytes[2] });
    }

    // Try Base64 3-byte WARP client_id (e.g. "AAAA" or "CAoM")
    const decoded = decodeBase64SmartAlloc(allocator, trimmed) catch return error.InvalidUri;
    defer allocator.free(decoded);
    if (decoded.len != 3) return error.InvalidUri;
    return try std.fmt.allocPrint(allocator, "{d},{d},{d}", .{ decoded[0], decoded[1], decoded[2] });
}

fn queryFirstOfAlloc(allocator: std.mem.Allocator, query: []const u8, keys: []const []const u8) !?[]u8 {
    for (keys) |k| {
        if (try queryValueAlloc(allocator, query, k)) |v| {
            if (v.len > 0) return v;
            allocator.free(v);
        }
    }
    return null;
}

fn parseWireGuard(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");

    var secret_from_auth: ?[]u8 = null;
    defer if (secret_from_auth) |v| allocator.free(v);
    var hostport: []const u8 = authority;
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        const userinfo = authority[0..at];
        hostport = authority[at + 1 ..];
        if (userinfo.len > 0) {
            secret_from_auth = try urlDecodeAlloc(allocator, userinfo);
        }
    }

    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    const secret_from_q = try queryFirstOfAlloc(allocator, query_main.query, &.{ "secretkey", "secretKey", "privatekey", "privateKey", "private-key" });
    defer if (secret_from_q) |v| allocator.free(v);
    const secret_key = if (secret_from_auth != null and secret_from_auth.?.len > 0)
        secret_from_auth.?
    else if (secret_from_q != null and secret_from_q.?.len > 0)
        secret_from_q.?
    else
        return error.InvalidUri;

    const public_key = (try queryFirstOfAlloc(allocator, query_main.query, &.{ "publickey", "publicKey", "public-key", "peer-public-key", "pub" })) orelse return error.InvalidUri;
    defer allocator.free(public_key);

    var node = try baseNode(allocator, "wireguard", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.wg_secret_key = try allocator.dupe(u8, secret_key);
    node.wg_public_key = try allocator.dupe(u8, public_key);

    if (try queryFirstOfAlloc(allocator, query_main.query, &.{ "presharedkey", "preSharedKey", "pre-shared-key", "psk" })) |v| {
        node.wg_preshared_key = v;
    }
    const addr_main = try queryFirstOfAlloc(allocator, query_main.query, &.{ "address", "ip", "local-address" });
    defer if (addr_main) |v| allocator.free(v);
    const addr_v6 = try queryFirstOfAlloc(allocator, query_main.query, &.{"ipv6"});
    defer if (addr_v6) |v| allocator.free(v);
    node.wg_address = try combineWireGuardAddressesAlloc(allocator, addr_main, addr_v6);

    if (try queryFirstOfAlloc(allocator, query_main.query, &.{"reserved"})) |raw_res| {
        defer allocator.free(raw_res);
        node.wg_reserved = try parseWireGuardReservedCanonicalAlloc(allocator, raw_res);
    }
    if (try queryFirstOfAlloc(allocator, query_main.query, &.{"mtu"})) |raw_mtu| {
        defer allocator.free(raw_mtu);
        node.wg_mtu = try parseWireGuardMtu(raw_mtu);
    }
    if (try queryFirstOfAlloc(allocator, query_main.query, &.{ "keepalive", "keepAlive", "persistent-keepalive", "persistentKeepalive" })) |raw_ka| {
        defer allocator.free(raw_ka);
        node.wg_keepalive = try parseWireGuardKeepAlive(raw_ka);
    }
    if (try queryFirstOfAlloc(allocator, query_main.query, &.{ "dns", "remoteDNS", "remote-dns" })) |v| {
        node.wg_remote_dns = v;
    }
    if (try queryFirstOfAlloc(allocator, query_main.query, &.{ "allowedips", "allowedIPs", "allowed-ips" })) |v| {
        node.wg_allowed_ips = v;
    }
    if (try xrayQueryObject(allocator, query_main.query, "fm")) |fm| {
        node.finalmask = fm;
    } else if (try xrayQueryObject(allocator, query_main.query, "finalmask")) |fm2| {
        node.finalmask = fm2;
    }

    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn looksLikeWireGuardConf(input: []const u8) bool {
    var has_interface = false;
    var has_peer = false;
    var it = std.mem.splitScalar(u8, trimBom(input), '\n');
    while (it.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0 or line[0] == '#' or line[0] == ';') continue;
        if (stringEqualsIgnoreCase(line, "[Interface]")) has_interface = true;
        if (stringEqualsIgnoreCase(line, "[Peer]")) has_peer = true;
        if (has_interface and has_peer) return true;
    }
    return false;
}

fn parseWireGuardConfIntoResult(allocator: std.mem.Allocator, content: []const u8, options: Options, result: *ParseResult) !void {
    const Section = enum { none, iface, peer };
    var sec: Section = .none;

    var iface_name: ?[]u8 = null;
    defer if (iface_name) |v| allocator.free(v);
    var iface_priv: ?[]u8 = null;
    defer if (iface_priv) |v| allocator.free(v);
    var iface_addr: ?[]u8 = null;
    defer if (iface_addr) |v| allocator.free(v);
    var iface_dns: ?[]u8 = null;
    defer if (iface_dns) |v| allocator.free(v);
    var iface_mtu: ?u16 = null;
    var iface_reserved: ?[]u8 = null;
    defer if (iface_reserved) |v| allocator.free(v);

    var peer_pub: ?[]u8 = null;
    defer if (peer_pub) |v| allocator.free(v);
    var peer_psk: ?[]u8 = null;
    defer if (peer_psk) |v| allocator.free(v);
    var peer_endpoint: ?[]u8 = null;
    defer if (peer_endpoint) |v| allocator.free(v);
    var peer_allowed: ?[]u8 = null;
    defer if (peer_allowed) |v| allocator.free(v);
    var peer_ka: ?u32 = null;
    var peer_reserved: ?[]u8 = null;
    defer if (peer_reserved) |v| allocator.free(v);
    var peer_active = false;

    const flushPeer = struct {
        fn call(
            alloc: std.mem.Allocator,
            opts: Options,
            res: *ParseResult,
            p_active: *bool,
            i_name: ?[]const u8,
            i_priv: ?[]const u8,
            i_addr: ?[]const u8,
            i_dns: ?[]const u8,
            i_mtu: ?u16,
            i_res: ?[]const u8,
            p_pub: *?[]u8,
            p_psk: *?[]u8,
            p_ep: *?[]u8,
            p_allowed: *?[]u8,
            p_ka: *?u32,
            p_res: *?[]u8,
        ) !void {
            if (!p_active.*) return;
            p_active.* = false;
            defer {
                if (p_pub.*) |v| alloc.free(v);
                p_pub.* = null;
                if (p_psk.*) |v| alloc.free(v);
                p_psk.* = null;
                if (p_ep.*) |v| alloc.free(v);
                p_ep.* = null;
                if (p_allowed.*) |v| alloc.free(v);
                p_allowed.* = null;
                p_ka.* = null;
                if (p_res.*) |v| alloc.free(v);
                p_res.* = null;
            }
            res.total_lines += 1;
            res.uri_lines += 1;
            const priv = i_priv orelse {
                res.invalid_lines += 1;
                return;
            };
            const pubk = p_pub.* orelse {
                res.invalid_lines += 1;
                return;
            };
            const ep = p_ep.* orelse {
                res.invalid_lines += 1;
                return;
            };
            const hp = splitHostPortAlloc(alloc, ep) catch {
                res.invalid_lines += 1;
                return;
            };
            defer hp.deinit(alloc);
            const default_name = try std.fmt.allocPrint(alloc, "WireGuard-{s}", .{hp.host});
            defer alloc.free(default_name);
            const name_text = if (i_name != null and i_name.?.len > 0) i_name.? else default_name;

            var node = try baseNode(alloc, "wireguard", name_text, hp.host, hp.port, opts);
            errdefer node.deinit(alloc);
            node.wg_secret_key = try alloc.dupe(u8, priv);
            node.wg_public_key = try alloc.dupe(u8, pubk);
            if (p_psk.*) |v| {
                if (v.len > 0) node.wg_preshared_key = try alloc.dupe(u8, v);
            }
            if (i_addr) |v| {
                if (v.len > 0) node.wg_address = try alloc.dupe(u8, v);
            }
            if (i_dns) |v| {
                if (v.len > 0) node.wg_remote_dns = try alloc.dupe(u8, v);
            }
            node.wg_mtu = i_mtu;
            if (p_allowed.*) |v| {
                if (v.len > 0) node.wg_allowed_ips = try alloc.dupe(u8, v);
            }
            node.wg_keepalive = p_ka.*;
            if (p_res.* orelse i_res) |raw_r| {
                if (raw_r.len > 0) {
                    node.wg_reserved = parseWireGuardReservedCanonicalAlloc(alloc, raw_r) catch {
                        node.deinit(alloc);
                        res.invalid_lines += 1;
                        return;
                    };
                }
            }
            try res.addOwnedNode(alloc, node);
        }
    }.call;

    var lines = std.mem.splitScalar(u8, trimBom(content), '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;
        if (line[0] == '#' or line[0] == ';') {
            const comment_body = std.mem.trim(u8, line[1..], " \t");
            if (std.mem.indexOfScalar(u8, comment_body, ':')) |c_idx| {
                const ck = std.mem.trim(u8, comment_body[0..c_idx], " \t");
                const cv = std.mem.trim(u8, comment_body[c_idx + 1 ..], " \t");
                if (stringEqualsIgnoreCase(ck, "Name") and cv.len > 0 and iface_name == null) {
                    setOwnedOptionalString(allocator, &iface_name, try allocator.dupe(u8, cv));
                }
            } else if (std.mem.indexOfScalar(u8, comment_body, '=')) |e_idx| {
                const ck = std.mem.trim(u8, comment_body[0..e_idx], " \t");
                const cv = std.mem.trim(u8, comment_body[e_idx + 1 ..], " \t");
                if (stringEqualsIgnoreCase(ck, "Reserved") and cv.len > 0 and iface_reserved == null) {
                    setOwnedOptionalString(allocator, &iface_reserved, try allocator.dupe(u8, cv));
                }
            }
            continue;
        }
        if (stringEqualsIgnoreCase(line, "[Interface]")) {
            try flushPeer(allocator, options, result, &peer_active, iface_name, iface_priv, iface_addr, iface_dns, iface_mtu, iface_reserved, &peer_pub, &peer_psk, &peer_endpoint, &peer_allowed, &peer_ka, &peer_reserved);
            if (iface_priv) |v| allocator.free(v);
            iface_priv = null;
            if (iface_addr) |v| allocator.free(v);
            iface_addr = null;
            if (iface_dns) |v| allocator.free(v);
            iface_dns = null;
            iface_mtu = null;
            if (iface_reserved) |v| allocator.free(v);
            iface_reserved = null;
            sec = .iface;
            continue;
        }
        if (stringEqualsIgnoreCase(line, "[Peer]")) {
            try flushPeer(allocator, options, result, &peer_active, iface_name, iface_priv, iface_addr, iface_dns, iface_mtu, iface_reserved, &peer_pub, &peer_psk, &peer_endpoint, &peer_allowed, &peer_ka, &peer_reserved);
            sec = .peer;
            peer_active = true;
            continue;
        }
        const eq_idx = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.mem.trim(u8, line[0..eq_idx], " \t");
        var v = std.mem.trim(u8, line[eq_idx + 1 ..], " \t");
        if (std.mem.indexOfScalar(u8, v, '#')) |h_idx| {
            v = std.mem.trim(u8, v[0..h_idx], " \t");
        }
        if (v.len == 0) continue;

        switch (sec) {
            .iface => {
                if (stringEqualsIgnoreCase(k, "PrivateKey")) {
                    setOwnedOptionalString(allocator, &iface_priv, try allocator.dupe(u8, v));
                } else if (stringEqualsIgnoreCase(k, "Address")) {
                    try appendYamlListOrScalarToSlot(allocator, &iface_addr, v);
                } else if (stringEqualsIgnoreCase(k, "DNS")) {
                    try appendYamlListOrScalarToSlot(allocator, &iface_dns, v);
                } else if (stringEqualsIgnoreCase(k, "MTU")) {
                    iface_mtu = parseWireGuardMtu(v) catch iface_mtu;
                } else if (stringEqualsIgnoreCase(k, "Reserved")) {
                    setOwnedOptionalString(allocator, &iface_reserved, try allocator.dupe(u8, v));
                }
            },
            .peer => {
                if (stringEqualsIgnoreCase(k, "PublicKey")) {
                    setOwnedOptionalString(allocator, &peer_pub, try allocator.dupe(u8, v));
                } else if (stringEqualsIgnoreCase(k, "PresharedKey") or stringEqualsIgnoreCase(k, "PreSharedKey")) {
                    setOwnedOptionalString(allocator, &peer_psk, try allocator.dupe(u8, v));
                } else if (stringEqualsIgnoreCase(k, "Endpoint")) {
                    setOwnedOptionalString(allocator, &peer_endpoint, try allocator.dupe(u8, v));
                } else if (stringEqualsIgnoreCase(k, "AllowedIPs")) {
                    try appendYamlListOrScalarToSlot(allocator, &peer_allowed, v);
                } else if (stringEqualsIgnoreCase(k, "PersistentKeepalive") or stringEqualsIgnoreCase(k, "KeepAlive")) {
                    peer_ka = parseWireGuardKeepAlive(v) catch peer_ka;
                } else if (stringEqualsIgnoreCase(k, "Reserved")) {
                    setOwnedOptionalString(allocator, &peer_reserved, try allocator.dupe(u8, v));
                }
            },
            .none => {},
        }
    }
    try flushPeer(allocator, options, result, &peer_active, iface_name, iface_priv, iface_addr, iface_dns, iface_mtu, iface_reserved, &peer_pub, &peer_psk, &peer_endpoint, &peer_allowed, &peer_ka, &peer_reserved);
}

fn parseNaive(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");
    const at = std.mem.lastIndexOfScalar(u8, authority, '@') orelse return error.InvalidUri;
    const auth = authority[0..at];
    const hostport = authority[at + 1 ..];
    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);

    const colon = std.mem.indexOfScalar(u8, auth, ':') orelse return error.InvalidUri;
    const username = auth[0..colon];
    const password = auth[colon + 1 ..];
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, scheme, name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.username = try urlDecodeAlloc(allocator, username);
    node.password = try urlDecodeAlloc(allocator, password);
    node.protocol = try allocator.dupe(u8, scheme["naive+".len..]);
    if (try queryValueAlloc(allocator, query_main.query, "sni")) |v| node.sni = v;
    if (try queryBoolValue(query_main.query, "insecure")) |v| node.allow_insecure = v;
    if (try queryValueAlloc(allocator, query_main.query, "extra-headers")) |v| node.protocol_param = v;
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn parseTuic(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "tuic");
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");
    const at = std.mem.lastIndexOfScalar(u8, authority, '@');

    var uuid: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    var hostport = authority;

    if (at) |pos| {
        const auth = authority[0..pos];
        hostport = authority[pos + 1 ..];
        if (std.mem.indexOfScalar(u8, auth, ':')) |colon| {
            uuid = auth[0..colon];
            password = auth[colon + 1 ..];
        } else if (std.ascii.indexOfIgnoreCase(auth, "%3a")) |colon| {
            uuid = auth[0..colon];
            password = auth[colon + 3 ..];
        }
    }

    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, "tuic", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    if (hp.host.len == 0 or hp.port == 0) return error.InvalidUri;
    node.uuid = if (uuid != null and uuid.?.len > 0) try urlDecodeAlloc(allocator, uuid.?) else try tuicQuery(allocator, query_main.query, &.{ "uuid", "id" });
    node.password = if (password != null and password.?.len > 0) try urlDecodeAlloc(allocator, password.?) else try tuicQuery(allocator, query_main.query, &.{ "password", "passwd", "token" });
    if (node.uuid == null or node.password == null) return error.InvalidUri;
    const query = query_main.query;
    node.alpn = try tuicQuery(allocator, query, &.{"alpn"});
    node.sni = try tuicQuery(allocator, query, &.{ "sni", "server_name", "server-name" });
    node.host = try tuicQuery(allocator, query, &.{"ip"});
    if (try tuicQuery(allocator, query, &.{ "udp_relay_mode", "udp-relay-mode", "udpRelayMode" })) |v| {
        defer allocator.free(v);
        const lower = try asciiLowerAlloc(allocator, v);
        node.udp_relay_mode = lower;
        if (!std.mem.eql(u8, lower, "native") and !std.mem.eql(u8, lower, "quic")) return error.InvalidUri;
    }
    if (try tuicQuery(allocator, query, &.{ "congestion_control", "congestion-controller", "congestion-control", "congestionControl" })) |v| {
        defer allocator.free(v);
        const cc = if (std.ascii.eqlIgnoreCase(v, "new_reno") or std.ascii.eqlIgnoreCase(v, "new-reno")) "newreno" else v;
        node.congestion_control = try asciiLowerAlloc(allocator, cc);
        const lower = node.congestion_control.?;
        if (!std.mem.eql(u8, lower, "bbr") and !std.mem.eql(u8, lower, "bbr3") and !std.mem.eql(u8, lower, "cubic") and !std.mem.eql(u8, lower, "newreno")) return error.InvalidUri;
    }
    node.allow_insecure = try tuicBool(allocator, query, &.{ "allow_insecure", "allowInsecure", "insecure", "skip_cert_verify", "skip-cert-verify" });
    node.disable_sni = try tuicBool(allocator, query, &.{ "disable_sni", "disable-sni" });
    node.zero_rtt_handshake = try tuicBool(allocator, query, &.{ "zero_rtt_handshake", "zero-rtt-handshake", "reduce-rtt", "reduce_rtt" });
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

fn normalizeHy2Ports(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const trimmed_all = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed_all.len == 0) return error.InvalidUri;
    var result: std.Io.Writer.Allocating = .init(allocator);
    defer result.deinit();
    var ports = std.mem.splitAny(u8, trimmed_all, ",/");
    while (ports.next()) |raw_item| {
        const item = std.mem.trim(u8, raw_item, " \t\r\n");
        if (item.len == 0) return error.InvalidUri;
        var bounds = std.mem.splitAny(u8, item, "-:");
        var first: u16 = 0;
        while (bounds.next()) |raw_bound| {
            const bound = std.mem.trim(u8, raw_bound, " \t\r\n");
            if (bound.len == 0 or std.mem.trim(u8, bound, "0123456789").len != 0) return error.InvalidUri;
            const port = try parsePort(bound);
            if (port == 0 or (first != 0 and (port < first or bounds.peek() != null))) return error.InvalidUri;
            if (first != 0) try result.writer.writeByte('-');
            try result.writer.print("{d}", .{port});
            first = port;
        }
        if (ports.peek() != null) try result.writer.writeByte(',');
    }
    return result.toOwnedSlice();
}

fn isValidHy2PortSpec(text: []const u8) bool {
    const trimmed_all = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed_all.len == 0) return false;
    var ports = std.mem.splitAny(u8, trimmed_all, ",/");
    while (ports.next()) |raw_item| {
        const item = std.mem.trim(u8, raw_item, " \t\r\n");
        if (item.len == 0) return false;
        var bounds = std.mem.splitAny(u8, item, "-:");
        var first: u16 = 0;
        while (bounds.next()) |raw_bound| {
            const bound = std.mem.trim(u8, raw_bound, " \t\r\n");
            if (bound.len == 0 or std.mem.trim(u8, bound, "0123456789").len != 0) return false;
            const port = parsePort(bound) catch return false;
            if (port == 0 or (first != 0 and (port < first or bounds.peek() != null))) return false;
            first = port;
        }
    }
    return true;
}

fn splitHy2HostPortText(hostport: []const u8) !struct { host: []const u8, port_text: []const u8 } {
    if (hostport.len == 0) return error.InvalidUri;
    if (hostport[0] != '[') {
        if (std.mem.indexOfScalar(u8, hostport, ':')) |first_colon| {
            if (std.mem.lastIndexOfScalar(u8, hostport, ':') != first_colon) {
                const candidate_host = hostport[0..first_colon];
                const candidate_ports = hostport[first_colon + 1 ..];
                if (candidate_host.len > 0 and isValidHy2PortSpec(candidate_ports)) {
                    return .{ .host = candidate_host, .port_text = candidate_ports };
                }
            }
        }
    }
    const hp = try splitHostPortText(hostport);
    return .{ .host = hp.host, .port_text = hp.port_text };
}

fn parseHy2(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");
    const at = std.mem.lastIndexOfScalar(u8, authority, '@');

    var password: ?[]const u8 = null;
    var hostport = authority;
    if (at) |pos| {
        password = authority[0..pos];
        hostport = authority[pos + 1 ..];
    }
    const hp = try splitHy2HostPortText(hostport);
    if (hp.host.len == 0 or password == null or password.?.len == 0) return error.InvalidUri;
    const mport = try queryValueAlloc(allocator, query_main.query, "mport");
    defer if (mport) |v| allocator.free(v);
    const authority_ports = if (hp.port_text.len == 0) "443" else hp.port_text;
    const ports = try normalizeHy2Ports(allocator, if (mport) |v| (if (v.len > 0) v else authority_ports) else authority_ports);
    errdefer allocator.free(ports);
    const first = ports[0 .. std.mem.indexOfAny(u8, ports, ",-") orelse ports.len];
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, scheme, name, hp.host, try parsePort(first), options);
    errdefer node.deinit(allocator);
    node.password = try urlDecodeAlloc(allocator, password.?);
    for ([_][]const u8{ "hopInterval", "hop-interval", "hop_interval" }) |key| {
        if (try queryValueAlloc(allocator, query_main.query, key)) |value| {
            defer allocator.free(value);
            if (value.len == 0) continue;
            const text = if (std.mem.endsWith(u8, value, "s")) value[0 .. value.len - 1] else value;
            if (std.mem.trim(u8, text, "0123456789").len != 0) return error.InvalidUri;
            const interval = std.fmt.parseInt(u31, text, 10) catch return error.InvalidUri;
            if (interval < 5) return error.InvalidUri;
            node.hy2_hop_interval = interval;
            break;
        }
    }
    if (try queryValueAlloc(allocator, query_main.query, "sni")) |v| node.sni = v;
    if (node.sni == null) {
        if (try queryValueAlloc(allocator, query_main.query, "peer")) |v| node.sni = v;
    }
    if (try queryValueAlloc(allocator, query_main.query, "obfs")) |v| node.obfs = v;
    if (try queryValueAlloc(allocator, query_main.query, "obfs-password")) |v| node.obfs_password = v;
    if (try queryValueAlloc(allocator, query_main.query, "pinSHA256")) |v| node.public_key = v;
    for ([_][]const u8{ "pcs", "hpkp" }) |key| {
        if (node.public_key == null) {
            if (try queryValueAlloc(allocator, query_main.query, key)) |v| node.public_key = v;
        }
    }
    if (try queryBoolValue(query_main.query, "insecure")) |v| node.allow_insecure = v;
    if (try queryBoolValue(query_main.query, "allowInsecure")) |v| node.allow_insecure = v;
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    node.hy2_ports = ports;
    return node;
}

fn parseAnyTls(allocator: std.mem.Allocator, line: []const u8, options: Options) !NormalizedNode {
    const body = try requireBody(line, "anytls");
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");
    const at = std.mem.lastIndexOfScalar(u8, authority, '@');
    const hostport = if (at) |i| authority[i + 1 ..] else authority;
    const password = if (at) |i| authority[0..i] else "";
    const hp = try splitHostPortAlloc(allocator, hostport);
    defer hp.deinit(allocator);
    const name = if (parts.fragment.len > 0) try urlDecodeAlloc(allocator, parts.fragment) else try allocator.dupe(u8, hp.host);
    defer allocator.free(name);

    var node = try baseNode(allocator, "anytls", name, hp.host, hp.port, options);
    errdefer node.deinit(allocator);
    node.password = if (password.len > 0) try urlDecodeAlloc(allocator, password) else try tuicQuery(allocator, query_main.query, &.{ "password", "passwd", "token" });
    if (node.password == null or node.password.?.len == 0) return error.InvalidUri;
    if (try queryValueAlloc(allocator, query_main.query, "sni")) |value| node.sni = value;
    if (node.sni == null) {
        if (try queryValueAlloc(allocator, query_main.query, "peer")) |value| node.sni = value;
    }
    for ([_][]const u8{ "pcs", "hpkp", "pinSHA256", "fingerprint" }) |key| {
        if (node.public_key != null) break;
        if (try queryValueAlloc(allocator, query_main.query, key)) |value| {
            if (std.mem.eql(u8, key, "fingerprint") and !looksLikeCertPinFingerprint(value)) {
                allocator.free(value);
            } else {
                node.public_key = value;
            }
        }
    }
    if (try queryBoolValue(query_main.query, "insecure")) |value| node.allow_insecure = value;
    if (try queryBoolValue(query_main.query, "allowInsecure")) |value| node.allow_insecure = value;
    if (try queryBoolValue(query_main.query, "allow_insecure")) |value| node.allow_insecure = value;
    if (try queryBoolValue(query_main.query, "skip_cert_verify")) |value| node.allow_insecure = value;
    if (try queryBoolValue(query_main.query, "skip-cert-verify")) |value| node.allow_insecure = value;
    var extra = AnyTlsOptions{};
    inline for (anytls_option_specs) |opt| {
        if (try queryValueAlloc(allocator, query_main.query, opt.name)) |v| {
            defer allocator.free(v);
            _ = try extra.set(opt.name, v);
        }
    }
    if (extra.present()) node.anytls_options = extra;
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    return node;
}

const MieruPortParsed = struct {
    first_port: u16,
    range: ?[]u8,
};

fn parseMieruPortOrRange(allocator: std.mem.Allocator, raw: []const u8) !MieruPortParsed {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return error.InvalidUri;
    if (std.mem.indexOfScalar(u8, trimmed, '-')) |dash| {
        const a_str = std.mem.trim(u8, trimmed[0..dash], " \t");
        const b_str = std.mem.trim(u8, trimmed[dash + 1 ..], " \t");
        if (std.mem.indexOfScalar(u8, b_str, '-') != null) return error.InvalidUri;
        const a = try parsePort(a_str);
        const b = try parsePort(b_str);
        if (a > b) return error.InvalidUri;
        if (a == b) return .{ .first_port = a, .range = null };
        const norm = try std.fmt.allocPrint(allocator, "{d}-{d}", .{ a, b });
        return .{ .first_port = a, .range = norm };
    }
    const p = try parsePort(trimmed);
    return .{ .first_port = p, .range = null };
}

fn normalizeMieruTransport(raw: []const u8) ![]const u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0 or std.ascii.eqlIgnoreCase(s, "TCP")) return "TCP";
    if (std.ascii.eqlIgnoreCase(s, "UDP")) return "UDP";
    return error.InvalidUri;
}

fn normalizeMieruMux(raw: []const u8) ![]const u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0 or std.ascii.eqlIgnoreCase(s, "MULTIPLEXING_DEFAULT") or std.ascii.eqlIgnoreCase(s, "DEFAULT")) return "MULTIPLEXING_LOW";
    if (std.ascii.eqlIgnoreCase(s, "OFF") or std.ascii.eqlIgnoreCase(s, "MULTIPLEXING_OFF")) return "MULTIPLEXING_OFF";
    if (std.ascii.eqlIgnoreCase(s, "LOW") or std.ascii.eqlIgnoreCase(s, "MULTIPLEXING_LOW")) return "MULTIPLEXING_LOW";
    if (std.ascii.eqlIgnoreCase(s, "MIDDLE") or std.ascii.eqlIgnoreCase(s, "MULTIPLEXING_MIDDLE")) return "MULTIPLEXING_MIDDLE";
    if (std.ascii.eqlIgnoreCase(s, "HIGH") or std.ascii.eqlIgnoreCase(s, "MULTIPLEXING_HIGH")) return "MULTIPLEXING_HIGH";
    return error.InvalidUri;
}

fn normalizeMieruHandshake(raw: []const u8) ![]const u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0 or std.ascii.eqlIgnoreCase(s, "HANDSHAKE_DEFAULT") or std.ascii.eqlIgnoreCase(s, "DEFAULT")) return "HANDSHAKE_STANDARD";
    if (std.ascii.eqlIgnoreCase(s, "STANDARD") or std.ascii.eqlIgnoreCase(s, "HANDSHAKE_STANDARD")) return "HANDSHAKE_STANDARD";
    if (std.ascii.eqlIgnoreCase(s, "NO_WAIT") or std.ascii.eqlIgnoreCase(s, "NOWAIT") or std.ascii.eqlIgnoreCase(s, "HANDSHAKE_NO_WAIT")) return "HANDSHAKE_NO_WAIT";
    return error.InvalidUri;
}

fn parseMieruMtu(raw: []const u8) !u16 {
    const s = std.mem.trim(u8, raw, " \t");
    const v = std.fmt.parseInt(u16, s, 10) catch return error.InvalidUri;
    if (v < 1280 or v > 1500) return error.InvalidUri;
    return v;
}

fn collectQueryValuesAlloc(allocator: std.mem.Allocator, query: []const u8, target_key: []const u8) !std.ArrayList([]u8) {
    var values = std.ArrayList([]u8){};
    errdefer {
        for (values.items) |v| allocator.free(v);
        values.deinit(allocator);
    }
    var pairs = std.mem.splitScalar(u8, query, '&');
    while (pairs.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const key = pair[0..eq];
        if (!std.ascii.eqlIgnoreCase(key, target_key)) continue;
        const decoded = try urlDecodeAlloc(allocator, pair[eq + 1 ..]);
        try values.append(allocator, decoded);
    }
    return values;
}

const ProtoReader = struct {
    data: []const u8,
    pos: usize = 0,

    fn readVarint(self: *ProtoReader) !u64 {
        var result: u64 = 0;
        var shift: u6 = 0;
        while (self.pos < self.data.len) {
            const b = self.data[self.pos];
            self.pos += 1;
            result |= @as(u64, b & 0x7f) << shift;
            if ((b & 0x80) == 0) return result;
            if (shift >= 63) return error.InvalidUri;
            shift += 7;
        }
        return error.InvalidUri;
    }

    fn readBytes(self: *ProtoReader) ![]const u8 {
        const len_u64 = try self.readVarint();
        if (len_u64 > self.data.len - self.pos) return error.InvalidUri;
        const len: usize = @intCast(len_u64);
        const out = self.data[self.pos .. self.pos + len];
        self.pos += len;
        return out;
    }

    fn skipField(self: *ProtoReader, wire_type: u3) !void {
        switch (wire_type) {
            0 => _ = try self.readVarint(),
            1 => {
                if (self.data.len - self.pos < 8) return error.InvalidUri;
                self.pos += 8;
            },
            2 => _ = try self.readBytes(),
            5 => {
                if (self.data.len - self.pos < 4) return error.InvalidUri;
                self.pos += 4;
            },
            else => return error.InvalidUri,
        }
    }
};

const MieruProtoBinding = struct {
    port: u16 = 0,
    port_range: ?[]const u8 = null,
    transport: []const u8 = "",
};

const MieruProtoServer = struct {
    host: []const u8 = "",
    bindings: std.ArrayList(MieruProtoBinding) = .{},

    fn deinit(self: *MieruProtoServer, allocator: std.mem.Allocator) void {
        self.bindings.deinit(allocator);
    }
};

fn parseMieruProtoConfig(
    allocator: std.mem.Allocator,
    raw_b64: []const u8,
    line: []const u8,
    options: Options,
    out: *std.ArrayList(NormalizedNode),
) !void {
    const decoded = decodeBase64SmartAlloc(allocator, raw_b64) catch return error.InvalidBase64;
    defer allocator.free(decoded);

    var profile_slices = std.ArrayList([]const u8){};
    defer profile_slices.deinit(allocator);
    var active_profile: []const u8 = "";

    var r = ProtoReader{ .data = decoded };
    while (r.pos < r.data.len) {
        const tag = try r.readVarint();
        const field_num = tag >> 3;
        const wire_type: u3 = @intCast(tag & 0x7);
        if (field_num == 1 and wire_type == 2) {
            try profile_slices.append(allocator, try r.readBytes());
        } else if (field_num == 2 and wire_type == 2) {
            active_profile = try r.readBytes();
        } else {
            try r.skipField(wire_type);
        }
    }
    if (profile_slices.items.len == 0) return error.InvalidUri;

    var chosen_profile: []const u8 = profile_slices.items[0];
    if (active_profile.len > 0) {
        for (profile_slices.items) |ps| {
            var pr = ProtoReader{ .data = ps };
            while (pr.pos < pr.data.len) {
                const tag = try pr.readVarint();
                const fn_num = tag >> 3;
                const wt: u3 = @intCast(tag & 0x7);
                if (fn_num == 1 and wt == 2) {
                    const pname = try pr.readBytes();
                    if (std.mem.eql(u8, pname, active_profile)) {
                        chosen_profile = ps;
                    }
                    break;
                } else {
                    try pr.skipField(wt);
                }
            }
        }
    }

    var profile_name: []const u8 = "";
    var username: []const u8 = "";
    var password: []const u8 = "";
    var mtu_opt: ?u16 = null;
    var mux_opt: ?[]const u8 = null;
    var hs_opt: ?[]const u8 = null;
    var tp_bytes: ?[]const u8 = null;
    var servers = std.ArrayList(MieruProtoServer){};
    defer {
        for (servers.items) |*s| s.deinit(allocator);
        servers.deinit(allocator);
    }

    var pr = ProtoReader{ .data = chosen_profile };
    while (pr.pos < pr.data.len) {
        const tag = try pr.readVarint();
        const field_num = tag >> 3;
        const wire_type: u3 = @intCast(tag & 0x7);
        if (field_num == 1 and wire_type == 2) {
            profile_name = try pr.readBytes();
        } else if (field_num == 2 and wire_type == 2) {
            var ur = ProtoReader{ .data = try pr.readBytes() };
            while (ur.pos < ur.data.len) {
                const utag = try ur.readVarint();
                const ufn = utag >> 3;
                const uwt: u3 = @intCast(utag & 0x7);
                if (ufn == 1 and uwt == 2) {
                    username = try ur.readBytes();
                } else if (ufn == 2 and uwt == 2) {
                    password = try ur.readBytes();
                } else {
                    try ur.skipField(uwt);
                }
            }
        } else if (field_num == 3 and wire_type == 2) {
            var srv = MieruProtoServer{};
            errdefer srv.deinit(allocator);
            var sr = ProtoReader{ .data = try pr.readBytes() };
            while (sr.pos < sr.data.len) {
                const stag = try sr.readVarint();
                const sfn = stag >> 3;
                const swt: u3 = @intCast(stag & 0x7);
                if ((sfn == 1 or sfn == 2) and swt == 2) {
                    const h = try sr.readBytes();
                    if (h.len > 0) srv.host = h;
                } else if (sfn == 3 and swt == 2) {
                    var b = MieruProtoBinding{};
                    var br = ProtoReader{ .data = try sr.readBytes() };
                    while (br.pos < br.data.len) {
                        const btag = try br.readVarint();
                        const bfn = btag >> 3;
                        const bwt: u3 = @intCast(btag & 0x7);
                        if (bfn == 1 and bwt == 0) {
                            const pv = try br.readVarint();
                            if (pv < 1 or pv > 65535) return error.InvalidUri;
                            b.port = @intCast(pv);
                        } else if (bfn == 2 and bwt == 0) {
                            const tv = try br.readVarint();
                            b.transport = switch (tv) {
                                1 => "UDP",
                                2 => "TCP",
                                else => return error.InvalidUri,
                            };
                        } else if (bfn == 3 and bwt == 2) {
                            b.port_range = try br.readBytes();
                        } else {
                            try br.skipField(bwt);
                        }
                    }
                    if (b.transport.len == 0) return error.InvalidUri;
                    if (b.port == 0 and (b.port_range == null or b.port_range.?.len == 0)) return error.InvalidUri;
                    try srv.bindings.append(allocator, b);
                } else {
                    try sr.skipField(swt);
                }
            }
            if (srv.host.len > 0 and srv.bindings.items.len > 0) {
                try servers.append(allocator, srv);
            } else {
                srv.deinit(allocator);
            }
        } else if (field_num == 4 and wire_type == 0) {
            const mv = try pr.readVarint();
            if (mv != 0) {
                if (mv < 1280 or mv > 1500) return error.InvalidUri;
                mtu_opt = @intCast(mv);
            }
        } else if (field_num == 5 and wire_type == 2) {
            var mr = ProtoReader{ .data = try pr.readBytes() };
            while (mr.pos < mr.data.len) {
                const mtag = try mr.readVarint();
                const mfn = mtag >> 3;
                const mwt: u3 = @intCast(mtag & 0x7);
                if (mfn == 1 and mwt == 0) {
                    const lv = try mr.readVarint();
                    mux_opt = switch (lv) {
                        1 => "MULTIPLEXING_OFF",
                        2 => "MULTIPLEXING_LOW",
                        3 => "MULTIPLEXING_MIDDLE",
                        4 => "MULTIPLEXING_HIGH",
                        else => "MULTIPLEXING_LOW",
                    };
                } else {
                    try mr.skipField(mwt);
                }
            }
        } else if (field_num == 6 and wire_type == 0) {
            const hv = try pr.readVarint();
            hs_opt = switch (hv) {
                2 => "HANDSHAKE_NO_WAIT",
                else => "HANDSHAKE_STANDARD",
            };
        } else if (field_num == 7 and wire_type == 2) {
            const tb = try pr.readBytes();
            if (tb.len > 0) tp_bytes = tb;
        } else {
            try pr.skipField(wire_type);
        }
    }

    if (username.len == 0 or username.len > 64 or password.len == 0 or password.len > 64) return error.InvalidUri;
    var total_bindings: usize = 0;
    for (servers.items) |srv| total_bindings += srv.bindings.items.len;
    if (total_bindings == 0) return error.InvalidUri;

    const tp_b64 = if (tp_bytes) |tb| try base64EncodeAlloc(allocator, tb) else null;
    defer if (tp_b64) |v| allocator.free(v);

    for (servers.items) |srv| {
        for (srv.bindings.items) |b| {
            const parsed_port = if (b.port_range) |pr_str| blk: {
                if (pr_str.len > 0) break :blk try parseMieruPortOrRange(allocator, pr_str);
                break :blk MieruPortParsed{ .first_port = b.port, .range = null };
            } else MieruPortParsed{ .first_port = b.port, .range = null };
            errdefer if (parsed_port.range) |rv| allocator.free(rv);

            const base_name = if (profile_name.len > 0) profile_name else srv.host;
            var pbuf: [8]u8 = undefined;
            const port_label = if (parsed_port.range) |rv| rv else try std.fmt.bufPrint(&pbuf, "{d}", .{parsed_port.first_port});
            const node_name = if (total_bindings > 1)
                try std.fmt.allocPrint(allocator, "{s}:{s}/{s}", .{ base_name, port_label, b.transport })
            else
                try allocator.dupe(u8, base_name);
            defer allocator.free(node_name);

            var node = try baseNode(allocator, "mieru", node_name, srv.host, parsed_port.first_port, options);
            errdefer node.deinit(allocator);
            node.username = try allocator.dupe(u8, username);
            node.password = try allocator.dupe(u8, password);
            node.mieru_transport = try allocator.dupe(u8, b.transport);
            node.mieru_port_range = parsed_port.range;
            if (mux_opt) |mv| node.mieru_mux = try allocator.dupe(u8, mv);
            if (hs_opt) |hv| node.mieru_handshake = try allocator.dupe(u8, hv);
            if (mtu_opt) |mtu| node.mieru_mtu = mtu;
            if (tp_b64) |tpv| node.mieru_tp = try allocator.dupe(u8, tpv);
            if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
            try out.append(allocator, node);
        }
    }
}

fn parseMieruMulti(
    allocator: std.mem.Allocator,
    scheme: []const u8,
    line: []const u8,
    options: Options,
    out: *std.ArrayList(NormalizedNode),
) !void {
    const body = try requireBody(line, scheme);
    const parts = splitFragment(body);
    const query_main = splitQuery(parts.before);
    const authority = std.mem.trimRight(u8, query_main.before, "/");

    // Official mieru:// base64 protobuf format (no '@' and no '?')
    if (std.ascii.eqlIgnoreCase(scheme, "mieru") and
        std.mem.indexOfScalar(u8, authority, '@') == null and
        query_main.query.len == 0)
    {
        return parseMieruProtoConfig(allocator, authority, line, options, out);
    }

    const at = std.mem.lastIndexOfScalar(u8, authority, '@') orelse return error.InvalidUri;
    const userinfo = authority[0..at];
    const hostport = authority[at + 1 ..];
    const colon = std.mem.indexOfScalar(u8, userinfo, ':') orelse return error.InvalidUri;
    const username = try urlDecodeAlloc(allocator, userinfo[0..colon]);
    defer allocator.free(username);
    const password = try urlDecodeAlloc(allocator, userinfo[colon + 1 ..]);
    defer allocator.free(password);
    if (username.len == 0 or username.len > 64 or password.len == 0 or password.len > 64) return error.InvalidUri;

    // Host may omit port (official mierus:// passes port=&protocol= in query) or include :port.
    var host: []const u8 = "";
    var auth_port_text: []const u8 = "";
    if (hostport.len == 0) return error.InvalidUri;
    if (hostport[0] == '[') {
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return error.InvalidUri;
        host = hostport[1..close];
        if (close + 1 < hostport.len) {
            if (hostport[close + 1] != ':') return error.InvalidUri;
            auth_port_text = hostport[close + 2 ..];
        }
    } else if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |cidx| {
        if (std.mem.indexOfScalar(u8, hostport[0..cidx], ':') != null) {
            // Bare IPv6 without port
            host = hostport;
        } else {
            host = hostport[0..cidx];
            auth_port_text = hostport[cidx + 1 ..];
        }
    } else {
        host = hostport;
    }
    if (host.len == 0) return error.InvalidUri;

    const profile_q = try queryValueAlloc(allocator, query_main.query, "profile");
    defer if (profile_q) |v| allocator.free(v);
    const base_name = if (parts.fragment.len > 0)
        try urlDecodeAlloc(allocator, parts.fragment)
    else if (profile_q != null and profile_q.?.len > 0)
        try allocator.dupe(u8, profile_q.?)
    else
        try allocator.dupe(u8, host);
    defer allocator.free(base_name);

    const mux_raw = try queryValueAlloc(allocator, query_main.query, "multiplexing");
    defer if (mux_raw) |v| allocator.free(v);
    const mux_norm = if (mux_raw) |v| (if (v.len > 0) try normalizeMieruMux(v) else null) else null;

    var hs_raw = try queryValueAlloc(allocator, query_main.query, "handshake-mode");
    if (hs_raw == null) hs_raw = try queryValueAlloc(allocator, query_main.query, "handshakeMode");
    defer if (hs_raw) |v| allocator.free(v);
    const hs_norm = if (hs_raw) |v| (if (v.len > 0) try normalizeMieruHandshake(v) else null) else null;

    const mtu_raw = try queryValueAlloc(allocator, query_main.query, "mtu");
    defer if (mtu_raw) |v| allocator.free(v);
    const mtu_val: ?u16 = if (mtu_raw) |v| (if (v.len > 0) try parseMieruMtu(v) else null) else null;

    var tp_raw = try queryValueAlloc(allocator, query_main.query, "traffic-pattern");
    if (tp_raw == null) tp_raw = try queryValueAlloc(allocator, query_main.query, "trafficPattern");
    defer if (tp_raw) |v| allocator.free(v);

    var port_list = try collectQueryValuesAlloc(allocator, query_main.query, "port");
    defer {
        for (port_list.items) |v| allocator.free(v);
        port_list.deinit(allocator);
    }
    var proto_list = try collectQueryValuesAlloc(allocator, query_main.query, "protocol");
    defer {
        for (proto_list.items) |v| allocator.free(v);
        proto_list.deinit(allocator);
    }

    if (port_list.items.len > 0) {
        if (proto_list.items.len == 0) {
            // Allow ?port=8443&transport=TCP fallback when only 1 port is present
            const tr_q = try queryValueAlloc(allocator, query_main.query, "transport");
            defer if (tr_q) |v| allocator.free(v);
            if (port_list.items.len != 1) return error.InvalidUri;
            try proto_list.append(allocator, try allocator.dupe(u8, tr_q orelse "TCP"));
        }
        if (port_list.items.len != proto_list.items.len) return error.InvalidUri;

        for (port_list.items, 0..) |p_str, idx| {
            const tr = try normalizeMieruTransport(proto_list.items[idx]);
            const parsed_port = try parseMieruPortOrRange(allocator, p_str);
            errdefer if (parsed_port.range) |rv| allocator.free(rv);

            var pbuf: [8]u8 = undefined;
            const port_label = if (parsed_port.range) |rv| rv else try std.fmt.bufPrint(&pbuf, "{d}", .{parsed_port.first_port});
            const node_name = if (port_list.items.len > 1)
                try std.fmt.allocPrint(allocator, "{s}:{s}/{s}", .{ base_name, port_label, tr })
            else
                try allocator.dupe(u8, base_name);
            defer allocator.free(node_name);

            var node = try baseNode(allocator, "mieru", node_name, host, parsed_port.first_port, options);
            errdefer node.deinit(allocator);
            node.username = try allocator.dupe(u8, username);
            node.password = try allocator.dupe(u8, password);
            node.mieru_transport = try allocator.dupe(u8, tr);
            node.mieru_port_range = parsed_port.range;
            if (mux_norm) |mv| node.mieru_mux = try allocator.dupe(u8, mv);
            if (hs_norm) |hv| node.mieru_handshake = try allocator.dupe(u8, hv);
            if (mtu_val) |mv| node.mieru_mtu = mv;
            if (tp_raw) |tv| {
                if (tv.len > 0) node.mieru_tp = try allocator.dupe(u8, tv);
            }
            if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
            try out.append(allocator, node);
        }
        return;
    }

    // Convenience URI format: mieru[s]://user:pass@host:port?transport=TCP&port-range=...#remark
    const pr_q = try queryValueAlloc(allocator, query_main.query, "port-range");
    defer if (pr_q) |v| allocator.free(v);
    const port_src = if (pr_q != null and pr_q.?.len > 0) pr_q.? else auth_port_text;
    if (port_src.len == 0) return error.InvalidUri;
    const parsed_port = try parseMieruPortOrRange(allocator, port_src);
    errdefer if (parsed_port.range) |rv| allocator.free(rv);

    var tr_raw = try queryValueAlloc(allocator, query_main.query, "transport");
    if (tr_raw == null and proto_list.items.len > 0) tr_raw = try allocator.dupe(u8, proto_list.items[0]);
    defer if (tr_raw) |v| allocator.free(v);
    const tr = try normalizeMieruTransport(tr_raw orelse "TCP");

    var node = try baseNode(allocator, "mieru", base_name, host, parsed_port.first_port, options);
    errdefer node.deinit(allocator);
    node.username = try allocator.dupe(u8, username);
    node.password = try allocator.dupe(u8, password);
    node.mieru_transport = try allocator.dupe(u8, tr);
    node.mieru_port_range = parsed_port.range;
    if (mux_norm) |mv| node.mieru_mux = try allocator.dupe(u8, mv);
    if (hs_norm) |hv| node.mieru_handshake = try allocator.dupe(u8, hv);
    if (mtu_val) |mv| node.mieru_mtu = mv;
    if (tp_raw) |tv| {
        if (tv.len > 0) node.mieru_tp = try allocator.dupe(u8, tv);
    }
    if (options.include_raw) node.raw_uri = try allocator.dupe(u8, line);
    try out.append(allocator, node);
}

fn parseMieruSingle(allocator: std.mem.Allocator, scheme: []const u8, line: []const u8, options: Options) !NormalizedNode {
    var nodes = std.ArrayList(NormalizedNode){};
    defer {
        for (nodes.items) |*n| n.deinit(allocator);
        nodes.deinit(allocator);
    }
    try parseMieruMulti(allocator, scheme, line, options, &nodes);
    if (nodes.items.len == 0) return error.InvalidUri;
    return nodes.orderedRemove(0);
}

fn baseNode(allocator: std.mem.Allocator, scheme: []const u8, name: []const u8, server: []const u8, port: u16, options: Options) !NormalizedNode {
    var node = NormalizedNode{
        .scheme = try allocator.dupe(u8, scheme),
        .name = "",
        .server = "",
        .port = port,
    };
    errdefer node.deinit(allocator);
    node.name = try sanitizeNodeNameAlloc(allocator, name);
    node.server = try allocator.dupe(u8, server);
    if (options.group) |v| node.group = try allocator.dupe(u8, v);
    if (options.source_tag) |v| node.source_tag = try allocator.dupe(u8, v);
    return node;
}

fn detectScheme(line: []const u8) ?[]const u8 {
    const marker = std.mem.indexOf(u8, line, "://") orelse return null;
    if (marker == 0) return null;
    const scheme = line[0..marker];
    return if (scheme.len > 0) scheme else null;
}

fn requireBody(line: []const u8, expected_scheme: []const u8) ![]const u8 {
    const prefix = try std.fmt.allocPrint(std.heap.c_allocator, "{s}://", .{expected_scheme});
    defer std.heap.c_allocator.free(prefix);
    if (!std.ascii.startsWithIgnoreCase(line, prefix)) return error.InvalidUri;
    return line[prefix.len..];
}

fn splitFragment(input: []const u8) struct { before: []const u8, fragment: []const u8 } {
    if (std.mem.indexOfScalar(u8, input, '#')) |idx| {
        return .{ .before = input[0..idx], .fragment = input[idx + 1 ..] };
    }
    return .{ .before = input, .fragment = "" };
}

fn splitQuery(input: []const u8) struct { before: []const u8, query: []const u8 } {
    if (std.mem.indexOfScalar(u8, input, '?')) |idx| {
        return .{ .before = input[0..idx], .query = input[idx + 1 ..] };
    }
    return .{ .before = input, .query = "" };
}

fn splitSsQuery(input: []const u8) struct { before: []const u8, query: []const u8 } {
    if (std.mem.indexOfScalar(u8, input, '?')) |idx| {
        return .{ .before = input[0..idx], .query = input[idx + 1 ..] };
    }
    if (std.mem.indexOfScalar(u8, input, '&')) |idx| {
        return .{ .before = input[0..idx], .query = input[idx + 1 ..] };
    }
    return .{ .before = input, .query = "" };
}

const HostPort = struct {
    host: []u8,
    port: u16,

    fn deinit(self: HostPort, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
    }
};

fn splitHostPortAlloc(allocator: std.mem.Allocator, hostport: []const u8) !HostPort {
    const parts = try splitHostPortText(hostport);
    const port = if (parts.port_text.len > 0) try parsePort(parts.port_text) else 443;
    return .{ .host = try allocator.dupe(u8, parts.host), .port = port };
}

fn splitHostPortText(hostport_raw: []const u8) !struct { host: []const u8, port_text: []const u8 } {
    const hostport = trimLineNoise(hostport_raw);
    var host: []const u8 = hostport;
    var port_text: []const u8 = "";
    if (hostport.len == 0) return error.InvalidUri;

    if (hostport[0] == '[') {
        const end = std.mem.indexOfScalar(u8, hostport, ']') orelse return error.InvalidUri;
        host = hostport[1..end];
        if (end + 1 < hostport.len) {
            if (hostport[end + 1] != ':') return error.InvalidUri;
            port_text = trimLineNoise(hostport[end + 2 ..]);
        }
    } else if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |idx| {
        if (std.mem.indexOfScalar(u8, hostport, ':') == idx) {
            host = trimLineNoise(hostport[0..idx]);
            port_text = trimLineNoise(hostport[idx + 1 ..]);
        } else {
            host = hostport;
        }
    }
    if (host.len == 0) return error.InvalidUri;

    return .{ .host = host, .port_text = port_text };
}

fn parsePort(text: []const u8) !u16 {
    return try std.fmt.parseInt(u16, text, 10);
}

fn fragmentOrDefault(allocator: std.mem.Allocator, line: []const u8, fallback: []const u8) ![]u8 {
    const parts = splitFragment(line);
    if (parts.fragment.len == 0) return allocator.dupe(u8, fallback);
    return try urlDecodeAlloc(allocator, parts.fragment);
}

fn extractSsUserinfoCandidate(body: []const u8) []const u8 {
    const at = std.mem.lastIndexOfScalar(u8, body, '@') orelse return body;
    return body[0..at];
}

fn writeJsonString(writer: anytype, value: []const u8) !void {
    try writer.print("{f}", .{std.json.fmt(value, .{})});
}

fn jsonObjectString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    if (value != .string) return null;
    return value.string;
}

fn jsonObjectTextAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap, key: []const u8) !?[]u8 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .string => try allocator.dupe(u8, value.string),
        .integer => try std.fmt.allocPrint(allocator, "{d}", .{value.integer}),
        .float => try std.fmt.allocPrint(allocator, "{d}", .{value.float}),
        .number_string => try allocator.dupe(u8, value.number_string),
        .bool => try allocator.dupe(u8, if (value.bool) "true" else "false"),
        else => null,
    };
}

fn trimBom(input: []const u8) []const u8 {
    if (input.len >= 3 and input[0] == 0xef and input[1] == 0xbb and input[2] == 0xbf) {
        return input[3..];
    }
    return input;
}

fn lowercaseHeadAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const head = input[0..@min(input.len, 4096)];
    const out = try allocator.dupe(u8, head);
    for (out) |*ch| {
        if (ch.* <= 0x7f) {
            ch.* = std.ascii.toLower(ch.*);
        }
    }
    return out;
}

fn looksLikeJson(input: []const u8) bool {
    return input.len > 1 and ((input[0] == '{' and input[input.len - 1] == '}') or (input[0] == '[' and input[input.len - 1] == ']'));
}

fn looksLikeHtml(input: []const u8) bool {
    const lower = lowercaseHeadAlloc(std.heap.c_allocator, input) catch return false;
    defer std.heap.c_allocator.free(lower);
    return std.mem.startsWith(u8, lower, "<!doctype html") or
        std.mem.startsWith(u8, lower, "<html") or
        std.mem.indexOf(u8, lower, "<html") != null;
}

fn looksLikeHtmlLoginPage(input: []const u8) bool {
    const lower = lowercaseHeadAlloc(std.heap.c_allocator, input) catch return false;
    defer std.heap.c_allocator.free(lower);
    return std.mem.indexOf(u8, lower, "cloudflare access") != null or
        std.mem.indexOf(u8, lower, "sign in") != null or
        std.mem.indexOf(u8, lower, "login") != null or
        std.mem.indexOf(u8, lower, "用户中心") != null or
        std.mem.indexOf(u8, lower, "登录") != null;
}

fn looksLikeHtmlRedirectPage(input: []const u8) bool {
    const lower = lowercaseHeadAlloc(std.heap.c_allocator, input) catch return false;
    defer std.heap.c_allocator.free(lower);
    return std.mem.indexOf(u8, lower, "window.location.replace(") != null or
        std.mem.indexOf(u8, lower, "window.location.href") != null or
        std.mem.indexOf(u8, lower, "window.location=") != null or
        std.mem.indexOf(u8, lower, "redirect_link") != null or
        std.mem.indexOf(u8, lower, "http-equiv=\"refresh\"") != null or
        std.mem.indexOf(u8, lower, "http-equiv='refresh'") != null or
        std.mem.indexOf(u8, lower, "/lander?sub=") != null or
        std.mem.indexOf(u8, lower, "fingerprint/iife.min.js") != null;
}

fn detectHtmlKind(input: []const u8) InputKind {
    if (looksLikeHtmlLoginPage(input)) return .html_login;
    if (looksLikeHtmlRedirectPage(input)) return .html_redirect;
    return .html_page;
}

fn extractHtmlRedirectTargetAlloc(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    const head = input[0..@min(input.len, 8192)];
    if (try extractQuotedUrlAfterLiteralAlloc(allocator, head, "window.location.replace(")) |value| return value;
    if (try extractAssignedQuotedUrlAlloc(allocator, head, "window.location.href")) |value| return value;
    if (try extractAssignedQuotedUrlAlloc(allocator, head, "window.location")) |value| return value;
    if (try extractAssignedQuotedUrlAlloc(allocator, head, "redirect_link")) |value| return value;
    if (try extractMetaRefreshUrlAlloc(allocator, head)) |value| return value;
    return null;
}

fn extractQuotedUrlAfterLiteralAlloc(allocator: std.mem.Allocator, input: []const u8, literal: []const u8) !?[]u8 {
    const pos = std.mem.indexOf(u8, input, literal) orelse return null;
    var idx = pos + literal.len;
    while (idx < input.len and isInlineSpace(input[idx])) : (idx += 1) {}
    return extractQuotedUrlAtAlloc(allocator, input, idx);
}

fn extractAssignedQuotedUrlAlloc(allocator: std.mem.Allocator, input: []const u8, literal: []const u8) !?[]u8 {
    const pos = std.mem.indexOf(u8, input, literal) orelse return null;
    var idx = pos + literal.len;
    while (idx < input.len and isInlineSpace(input[idx])) : (idx += 1) {}
    if (idx >= input.len or input[idx] != '=') return null;
    idx += 1;
    while (idx < input.len and isInlineSpace(input[idx])) : (idx += 1) {}
    return extractQuotedUrlAtAlloc(allocator, input, idx);
}

fn extractQuotedUrlAtAlloc(allocator: std.mem.Allocator, input: []const u8, idx: usize) !?[]u8 {
    if (idx >= input.len) return null;
    const quote = input[idx];
    if (quote != '\'' and quote != '"') return null;
    const start = idx + 1;
    var end = start;
    while (end < input.len) : (end += 1) {
        if (input[end] == '\\' and end + 1 < input.len) {
            end += 1;
            continue;
        }
        if (input[end] == quote) break;
    }
    if (end >= input.len or end <= start) return null;
    return try sanitizeRedirectTargetAlloc(allocator, input[start..end]);
}

fn extractMetaRefreshUrlAlloc(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    const lower = try lowercasePrefixAlloc(allocator, input, 8192);
    defer allocator.free(lower);
    const pos = std.mem.indexOf(u8, lower, "url=") orelse return null;
    var idx = pos + 4;
    while (idx < input.len and isInlineSpace(input[idx])) : (idx += 1) {}
    if (idx >= input.len) return null;
    if (input[idx] == '\'' or input[idx] == '"') {
        return extractQuotedUrlAtAlloc(allocator, input, idx);
    }
    var end = idx;
    while (end < input.len and !isMetaRefreshTerminator(input[end])) : (end += 1) {}
    if (end <= idx) return null;
    return try sanitizeRedirectTargetAlloc(allocator, input[idx..end]);
}

fn sanitizeRedirectTargetAlloc(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    var out = try allocator.dupe(u8, trimmed);
    out = try replaceOwnedAlloc(allocator, out, "\\/", "/");
    out = try replaceOwnedAlloc(allocator, out, "\\u0026", "&");
    out = try replaceOwnedAlloc(allocator, out, "&amp;", "&");
    return out;
}

fn replaceOwnedAlloc(allocator: std.mem.Allocator, input: []u8, needle: []const u8, replacement: []const u8) ![]u8 {
    const replaced = try std.mem.replaceOwned(u8, allocator, input, needle, replacement);
    allocator.free(input);
    return replaced;
}

fn lowercasePrefixAlloc(allocator: std.mem.Allocator, input: []const u8, max_len: usize) ![]u8 {
    const head = input[0..@min(input.len, max_len)];
    const out = try allocator.dupe(u8, head);
    for (out) |*ch| {
        if (ch.* <= 0x7f) {
            ch.* = std.ascii.toLower(ch.*);
        }
    }
    return out;
}

fn isInlineSpace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n';
}

fn isMetaRefreshTerminator(ch: u8) bool {
    return isInlineSpace(ch) or ch == '"' or ch == '\'' or ch == '>' or ch == ';';
}

fn isClashYamlTopProfileKey(key: []const u8) bool {
    return stringEqualsIgnoreCase(key, "proxy-groups") or
        stringEqualsIgnoreCase(key, "proxy group") or
        stringEqualsIgnoreCase(key, "rules") or
        stringEqualsIgnoreCase(key, "rule") or
        stringEqualsIgnoreCase(key, "port") or
        stringEqualsIgnoreCase(key, "socks-port") or
        stringEqualsIgnoreCase(key, "redir-port") or
        stringEqualsIgnoreCase(key, "mixed-port") or
        stringEqualsIgnoreCase(key, "tproxy-port") or
        stringEqualsIgnoreCase(key, "external-controller");
}

fn isKnownClashProxyType(value_raw: []const u8) bool {
    var value = std.mem.trim(u8, value_raw, " \t");
    if (value.len >= 2 and ((value[0] == '"' and value[value.len - 1] == '"') or (value[0] == '\'' and value[value.len - 1] == '\''))) {
        value = value[1 .. value.len - 1];
    }
    return stringEqualsIgnoreCase(value, "ss") or
        stringEqualsIgnoreCase(value, "ssr") or
        stringEqualsIgnoreCase(value, "vmess") or
        stringEqualsIgnoreCase(value, "vless") or
        stringEqualsIgnoreCase(value, "trojan") or
        stringEqualsIgnoreCase(value, "hysteria") or
        stringEqualsIgnoreCase(value, "hysteria2") or
        stringEqualsIgnoreCase(value, "hy2") or
        stringEqualsIgnoreCase(value, "tuic") or
        stringEqualsIgnoreCase(value, "anytls") or
        stringEqualsIgnoreCase(value, "socks5") or
        stringEqualsIgnoreCase(value, "http") or
        stringEqualsIgnoreCase(value, "snell") or
        stringEqualsIgnoreCase(value, "wireguard") or
        stringEqualsIgnoreCase(value, "naive") or
        stringEqualsIgnoreCase(value, "mieru") or
        stringEqualsIgnoreCase(value, "ssh");
}

const ClashProxyProbe = struct {
    has_known_type: bool = false,
    has_any_type: bool = false,
    has_name: bool = false,
    has_server: bool = false,
    has_port: bool = false,

    fn feedKeyValue(self: *ClashProxyProbe, key: []const u8, value: []const u8) void {
        if (value.len == 0) return;
        if (stringEqualsIgnoreCase(key, "type")) {
            self.has_any_type = true;
            if (isKnownClashProxyType(value)) self.has_known_type = true;
        } else if (stringEqualsIgnoreCase(key, "name")) {
            self.has_name = true;
        } else if (stringEqualsIgnoreCase(key, "server")) {
            self.has_server = true;
        } else if (stringEqualsIgnoreCase(key, "port") or stringEqualsIgnoreCase(key, "ports") or stringEqualsIgnoreCase(key, "port-range")) {
            self.has_port = true;
        }
    }

    fn isValid(self: ClashProxyProbe) bool {
        if (self.has_known_type and (self.has_server or self.has_name or self.has_port)) return true;
        return self.has_any_type and self.has_server and self.has_port;
    }
};

fn probeClashFlowMap(body: []const u8) bool {
    var probe = ClashProxyProbe{};
    var start: usize = 0;
    var idx: usize = 0;
    var in_single = false;
    var in_double = false;
    var escape = false;
    var brace_depth: usize = 0;
    var bracket_depth: usize = 0;

    while (idx <= body.len) : (idx += 1) {
        const at_end = idx == body.len;
        if (!at_end) {
            const ch = body[idx];
            if (escape) {
                escape = false;
                continue;
            }
            if (in_double and ch == '\\') {
                escape = true;
                continue;
            }
            if (!in_double and ch == '\'') {
                in_single = !in_single;
                continue;
            }
            if (!in_single and ch == '"') {
                in_double = !in_double;
                continue;
            }
            if (!in_single and !in_double) {
                if (ch == '{') {
                    brace_depth += 1;
                    continue;
                } else if (ch == '}' and brace_depth > 0) {
                    brace_depth -= 1;
                    continue;
                } else if (ch == '[') {
                    bracket_depth += 1;
                    continue;
                } else if (ch == ']' and bracket_depth > 0) {
                    bracket_depth -= 1;
                    continue;
                } else if (ch != ',' or brace_depth != 0 or bracket_depth != 0) {
                    continue;
                }
            } else {
                continue;
            }
        }
        const part = std.mem.trim(u8, body[start..idx], " \t");
        if (part.len > 0) {
            if (splitYamlKeyValue(part)) |kv| {
                probe.feedKeyValue(kv.key, kv.value);
                if (probe.isValid()) return true;
            }
        }
        start = idx + 1;
    }
    return probe.isValid();
}

fn looksLikeClashYaml(input: []const u8) bool {
    const clean = trimBom(input);
    var lines = std.mem.splitScalar(u8, clean, '\n');

    var has_proxies_section = false;
    var has_profile_key = false;
    var in_proxies = false;
    var in_item = false;
    var item_indent: usize = 0;
    var probe = ClashProxyProbe{};

    while (lines.next()) |line_raw| {
        const raw_line = std.mem.trimRight(u8, line_raw, "\r");
        if (raw_line.len == 0) continue;

        const indent = countLeadingSpaces(raw_line);
        if (!in_proxies and indent > 0) continue;
        if (!in_proxies and raw_line[0] == '#') continue;
        if (!in_proxies) {
            const scan_limit = @min(raw_line.len, 64);
            if (std.mem.indexOfScalar(u8, raw_line[0..scan_limit], ':') == null) continue;
        }

        const no_comment = trimYamlComment(raw_line);
        const trimmed = std.mem.trim(u8, no_comment, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (in_proxies) {
            const is_item = std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ");
            if (indent == 0 and !is_item) {
                in_proxies = false;
                in_item = false;
            } else {
                if (is_item) {
                    in_item = true;
                    item_indent = indent;
                    probe = .{};
                    const first_rest = if (trimmed.len <= 1) "" else std.mem.trim(u8, trimmed[2..], " \t");
                    if (first_rest.len >= 2 and first_rest[0] == '{' and first_rest[first_rest.len - 1] == '}') {
                        if (probeClashFlowMap(first_rest[1 .. first_rest.len - 1])) return true;
                        in_item = false;
                    } else if (first_rest.len > 0) {
                        if (splitYamlKeyValue(first_rest)) |kv| {
                            probe.feedKeyValue(kv.key, kv.value);
                            if (probe.isValid()) return true;
                        }
                    }
                } else if (in_item and indent > item_indent) {
                    if (splitYamlKeyValue(trimmed)) |kv| {
                        probe.feedKeyValue(kv.key, kv.value);
                        if (probe.isValid()) return true;
                    }
                }
                continue;
            }
        }

        if (indent != 0) continue;
        if (std.mem.eql(u8, trimmed, "proxies:") or std.mem.eql(u8, trimmed, "Proxy:")) {
            has_proxies_section = true;
            in_proxies = true;
            in_item = false;
            probe = .{};
            continue;
        }
        if (splitYamlKeyValue(trimmed)) |kv| {
            if ((std.mem.eql(u8, kv.key, "proxies") or std.mem.eql(u8, kv.key, "Proxy")) and std.mem.eql(u8, kv.value, "[]")) {
                has_proxies_section = true;
            } else if (isClashYamlTopProfileKey(kv.key)) {
                has_profile_key = true;
            }
        }
    }

    return has_proxies_section and has_profile_key;
}

fn looksLikeSsepEnvelope(allocator: std.mem.Allocator, input: []const u8) bool {
    if (!looksLikeJson(input)) return false;
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, input, .{}) catch return false;
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const obj = parsed.value.object;
    return obj.contains("v") and obj.contains("alg") and (obj.contains("data") or obj.contains("payload")) and (obj.contains("req") or obj.contains("request"));
}

fn looksLikeJsonError(allocator: std.mem.Allocator, input: []const u8) bool {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, input, .{}) catch return false;
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const obj = parsed.value.object;
    if (obj.contains("error") or obj.contains("errors")) return true;
    if (obj.contains("msg") or obj.contains("message")) return true;
    if (obj.contains("status")) return true;
    if (obj.contains("code") and !obj.contains("proxies") and !obj.contains("outbounds")) return true;
    if (obj.get("success")) |value| {
        if (value == .bool and value.bool == false) return true;
    }
    return false;
}

fn looksLikeUriLines(input: []const u8) bool {
    var lines = std.mem.tokenizeAny(u8, input, "\r\n");
    var matched: usize = 0;
    while (lines.next()) |line_raw| {
        const line = trimLineNoise(line_raw);
        if (line.len == 0 or line[0] == '#') continue;
        const scheme = detectScheme(line) orelse continue;
        if (isSupportedScheme(scheme)) matched += 1;
    }
    return matched > 0;
}

fn isSupportedScheme(scheme: []const u8) bool {
    return std.ascii.eqlIgnoreCase(scheme, "ss") or
        std.ascii.eqlIgnoreCase(scheme, "ssr") or
        std.ascii.eqlIgnoreCase(scheme, "vmess") or
        std.ascii.eqlIgnoreCase(scheme, "vless") or
        std.ascii.eqlIgnoreCase(scheme, "trojan") or
        std.ascii.eqlIgnoreCase(scheme, "naive+https") or
        std.ascii.eqlIgnoreCase(scheme, "naive+quic") or
        std.ascii.eqlIgnoreCase(scheme, "tuic") or
        std.ascii.eqlIgnoreCase(scheme, "hy2") or
        std.ascii.eqlIgnoreCase(scheme, "hysteria2") or
        std.ascii.eqlIgnoreCase(scheme, "anytls") or
        std.ascii.eqlIgnoreCase(scheme, "socks5") or
        std.ascii.eqlIgnoreCase(scheme, "socks") or
        std.ascii.eqlIgnoreCase(scheme, "mieru") or
        std.ascii.eqlIgnoreCase(scheme, "mierus") or
        std.ascii.eqlIgnoreCase(scheme, "wireguard") or
        std.ascii.eqlIgnoreCase(scheme, "wg");
}

fn looksLikeTextError(input: []const u8) bool {
    const lower = lowercaseHeadAlloc(std.heap.c_allocator, input) catch return false;
    defer std.heap.c_allocator.free(lower);
    return std.mem.indexOf(u8, lower, "error:") != null or
        std.mem.indexOf(u8, lower, "参数缺失") != null or
        std.mem.indexOf(u8, lower, "请重新获取订阅") != null or
        std.mem.indexOf(u8, lower, "nice try") != null or
        std.mem.indexOf(u8, lower, "can not find user") != null or
        std.mem.indexOf(u8, lower, "pass wrong") != null or
        std.mem.indexOf(u8, lower, "uncorrect token") != null or
        std.mem.indexOf(u8, lower, "incorrect token") != null or
        std.mem.indexOf(u8, lower, "invalid service") != null or
        std.mem.indexOf(u8, lower, "not active") != null or
        std.mem.indexOf(u8, lower, "link not found") != null or
        std.mem.indexOf(u8, lower, "obsolete") != null or
        std.mem.indexOf(u8, lower, "api url is obsolete") != null or
        std.mem.indexOf(u8, lower, "service is not under normal status") != null or
        std.mem.indexOf(u8, lower, "please submit ticket") != null or
        std.mem.indexOf(u8, lower, "产品状态异常") != null or
        std.mem.indexOf(u8, lower, "forbidden") != null or
        std.mem.indexOf(u8, lower, "access denied") != null or
        std.mem.indexOf(u8, lower, "denied") != null or
        std.mem.indexOf(u8, lower, "expired") != null;
}

fn maybeDecodeBase64Text(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    if (!looksLikeBase64(input)) return null;
    return decodeBase64TextRelaxedAlloc(allocator, input) catch null;
}

fn maybeDecodeBase64Utf8Alloc(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    if (!looksLikeBase64(input)) return null;
    const decoded = decodeBase64SmartAlloc(allocator, input) catch return null;
    errdefer allocator.free(decoded);
    if (!std.unicode.utf8ValidateSlice(decoded)) {
        allocator.free(decoded);
        return null;
    }
    return decoded;
}

fn isLikelyPrintableText(input: []const u8) bool {
    if (input.len == 0) return false;
    for (input) |ch| {
        if (ch == '\n' or ch == '\r' or ch == '\t') continue;
        if (ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

fn maybeDecodeBase64PrintableAlloc(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    const decoded = try maybeDecodeBase64Utf8Alloc(allocator, input) orelse return null;
    if (!isLikelyPrintableText(decoded)) {
        allocator.free(decoded);
        return null;
    }
    return decoded;
}

fn maybeDecodeBase64JsonAlloc(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    const decoded = try maybeDecodeBase64Utf8Alloc(allocator, input) orelse return null;
    if (!looksLikeJson(std.mem.trim(u8, decoded, " \t\r\n"))) {
        allocator.free(decoded);
        return null;
    }
    return decoded;
}

fn maybeDecodeBase64Lossy(allocator: std.mem.Allocator, input: []const u8) !?[]u8 {
    if (!looksLikeBase64(input)) return null;
    return decodeBase64SmartAlloc(allocator, input) catch null;
}

fn decodeBase64TextRelaxedAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return decodeBase64SmartAlloc(allocator, input) catch |err| switch (err) {
        error.InvalidBase64, error.InvalidPadding, error.InvalidCharacter => blk: {
            const cleaned = try stripWhitespaceAlloc(allocator, input);
            defer allocator.free(cleaned);
            if (cleaned.len > 1 and cleaned.len % 4 == 1) {
                break :blk try decodeBase64Alloc(allocator, cleaned[0 .. cleaned.len - 1], std.mem.indexOfAny(u8, cleaned, "-_") != null);
            }
            return err;
        },
        else => return err,
    };
}

fn looksLikeBase64(input: []const u8) bool {
    var useful: usize = 0;
    for (input) |ch| {
        if (ch == '\r' or ch == '\n' or ch == '\t' or ch == ' ') continue;
        if ((ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9') or ch == '+' or ch == '/' or ch == '=' or ch == '-' or ch == '_') {
            useful += 1;
            continue;
        }
        return false;
    }
    return useful > 0;
}

fn decodeBase64SmartAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const cleaned = try stripWhitespaceAlloc(allocator, input);
    defer allocator.free(cleaned);
    if (cleaned.len == 0) return error.InvalidBase64;

    if (std.mem.indexOfAny(u8, cleaned, "-_")) |_| {
        return decodeBase64Alloc(allocator, cleaned, true);
    }
    return decodeBase64Alloc(allocator, cleaned, false);
}

fn decodeBase64Alloc(allocator: std.mem.Allocator, input: []const u8, url_safe: bool) ![]u8 {
    const padded = try padBase64Alloc(allocator, input);
    defer allocator.free(padded);

    if (url_safe) {
        const converted = try allocator.dupe(u8, padded);
        defer allocator.free(converted);
        for (converted) |*ch| {
            if (ch.* == '-') ch.* = '+';
            if (ch.* == '_') ch.* = '/';
        }
        return decodeBase64StandardAlloc(allocator, converted);
    }
    return decodeBase64StandardAlloc(allocator, padded);
}

fn decodeBase64StandardAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const Decoder = std.base64.standard.Decoder;
    const size = try Decoder.calcSizeForSlice(input);
    const out = try allocator.alloc(u8, size);
    errdefer allocator.free(out);
    try Decoder.decode(out, input);
    return out;
}

fn padBase64Alloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const pad_len = (4 - (input.len % 4)) % 4;
    var out = try allocator.alloc(u8, input.len + pad_len);
    @memcpy(out[0..input.len], input);
    for (out[input.len..]) |*ch| ch.* = '=';
    return out;
}

fn stripWhitespaceAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var list = std.ArrayList(u8){};
    defer list.deinit(allocator);
    for (input) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') continue;
        try list.append(allocator, ch);
    }
    return try list.toOwnedSlice(allocator);
}

fn urlDecodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return percentDecodeLenientAlloc(allocator, input);
}

fn percentDecodeLenientAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%' and i + 2 < input.len) {
            if (hexNibble(input[i + 1])) |hi| {
                if (hexNibble(input[i + 2])) |lo| {
                    try out.append(allocator, (hi << 4) | lo);
                    i += 3;
                    continue;
                } else |_| {}
            } else |_| {}
        }
        try out.append(allocator, input[i]);
        i += 1;
    }
    return try out.toOwnedSlice(allocator);
}

fn sanitizeNodeNameAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    if (input.len == 0) return try allocator.dupe(u8, "");
    if (std.unicode.utf8ValidateSlice(input) and std.mem.indexOfAny(u8, input, "\x00\r\n") == null) {
        return try allocator.dupe(u8, input);
    }

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == 0) {
            i += 1;
            continue;
        }
        if (input[i] == '\r' or input[i] == '\n') {
            try out.append(allocator, ' ');
            i += 1;
            continue;
        }
        if (i + 5 < input.len) {
            if (decodeCesu8SurrogatePair(input[i .. i + 6])) |codepoint| {
                var buf: [4]u8 = undefined;
                const len = std.unicode.utf8Encode(codepoint, &buf) catch 0;
                if (len > 0) try out.appendSlice(allocator, buf[0..len]);
                i += 6;
                continue;
            }
        }
        const width = std.unicode.utf8ByteSequenceLength(input[i]) catch {
            i += 1;
            continue;
        };
        if (i + width <= input.len) {
            const slice = input[i .. i + width];
            if (std.unicode.utf8ValidateSlice(slice)) {
                try out.appendSlice(allocator, slice);
                i += width;
                continue;
            }
        }
        i += 1;
    }

    const trimmed = std.mem.trim(u8, out.items, " \t\r\n");
    return try allocator.dupe(u8, trimmed);
}

fn sanitizeSsRemarkAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    if (input.len == 0) return try allocator.dupe(u8, "");
    if (std.unicode.utf8ValidateSlice(input)) {
        return try allocator.dupe(u8, std.mem.trim(u8, input, " \t\r\n"));
    }

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        if (i + 5 < input.len) {
            if (decodeCesu8SurrogatePair(input[i .. i + 6])) |codepoint| {
                var buf: [4]u8 = undefined;
                const len = std.unicode.utf8Encode(codepoint, &buf) catch 0;
                if (len > 0) try out.appendSlice(allocator, buf[0..len]);
                i += 6;
                continue;
            }
        }

        const width = std.unicode.utf8ByteSequenceLength(input[i]) catch {
            i += 1;
            continue;
        };
        if (i + width <= input.len) {
            const slice = input[i .. i + width];
            if (std.unicode.utf8ValidateSlice(slice)) {
                try out.appendSlice(allocator, slice);
                i += width;
                continue;
            }
        }
        i += 1;
    }

    const trimmed = std.mem.trim(u8, out.items, " \t\r\n");
    return try allocator.dupe(u8, trimmed);
}

fn decodeCesu8SurrogatePair(input: []const u8) ?u21 {
    if (input.len < 6) return null;
    const hi = decodeCesu8Surrogate(input[0..3]) orelse return null;
    const lo = decodeCesu8Surrogate(input[3..6]) orelse return null;
    if (hi < 0xD800 or hi > 0xDBFF) return null;
    if (lo < 0xDC00 or lo > 0xDFFF) return null;
    return @as(u21, 0x10000) +
        (@as(u21, hi - 0xD800) << 10) +
        @as(u21, lo - 0xDC00);
}

fn decodeCesu8Surrogate(input: []const u8) ?u16 {
    if (input.len != 3) return null;
    if ((input[0] & 0xF0) != 0xE0) return null;
    if ((input[1] & 0xC0) != 0x80 or (input[2] & 0xC0) != 0x80) return null;
    const codepoint: u16 = (@as(u16, input[0] & 0x0F) << 12) |
        (@as(u16, input[1] & 0x3F) << 6) |
        @as(u16, input[2] & 0x3F);
    if (codepoint < 0xD800 or codepoint > 0xDFFF) return null;
    return codepoint;
}

fn hexNibble(ch: u8) !u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => error.InvalidPercentEncoding,
    };
}

fn queryValueAlloc(allocator: std.mem.Allocator, query: []const u8, key: []const u8) !?[]u8 {
    if (query.len == 0) return null;
    var parts = std.mem.splitScalar(u8, query, '&');
    while (parts.next()) |part| {
        if (part.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse {
            if (std.mem.eql(u8, part, key)) return try allocator.dupe(u8, "");
            continue;
        };
        if (!std.mem.eql(u8, part[0..eq], key)) continue;
        return try urlDecodeAlloc(allocator, part[eq + 1 ..]);
    }
    return null;
}

fn tuicQuery(allocator: std.mem.Allocator, query: []const u8, keys: []const []const u8) !?[]u8 {
    for (keys) |key| {
        if (try queryValueAlloc(allocator, query, key)) |value| {
            if (value.len > 0) return value;
            allocator.free(value);
        }
    }
    return null;
}

fn tuicBool(allocator: std.mem.Allocator, query: []const u8, keys: []const []const u8) !?bool {
    const value = try tuicQuery(allocator, query, keys) orelse return null;
    defer allocator.free(value);
    for ([_][]const u8{ "1", "true", "yes", "on" }) |s| if (std.ascii.eqlIgnoreCase(value, s)) return true;
    for ([_][]const u8{ "0", "false", "no", "off" }) |s| if (std.ascii.eqlIgnoreCase(value, s)) return false;
    return error.InvalidUri;
}

fn decodeOptionalB64QueryValue(allocator: std.mem.Allocator, query: []const u8, key: []const u8) !?[]u8 {
    const raw = try queryValueAlloc(allocator, query, key) orelse return null;
    defer allocator.free(raw);
    if (raw.len == 0) return null;
    return try decodeBase64SmartAlloc(allocator, raw);
}

fn queryBoolValue(query: []const u8, key: []const u8) !?bool {
    var buf_allocator = std.heap.c_allocator;
    const value = try queryValueAlloc(buf_allocator, query, key);
    defer if (value) |v| buf_allocator.free(v);
    if (value) |v| {
        const lowered = try asciiLowerAlloc(buf_allocator, v);
        defer buf_allocator.free(lowered);
        if (std.mem.eql(u8, lowered, "1") or std.mem.eql(u8, lowered, "true") or std.mem.eql(u8, lowered, "yes") or std.mem.eql(u8, lowered, "on")) return true;
        if (std.mem.eql(u8, lowered, "0") or std.mem.eql(u8, lowered, "false") or std.mem.eql(u8, lowered, "no") or std.mem.eql(u8, lowered, "off")) return false;
    }
    return null;
}

fn asciiLowerAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, input);
    for (out) |*ch| ch.* = std.ascii.toLower(ch.*);
    return out;
}

fn stringEqualsIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |lhs, rhs| {
        if (std.ascii.toLower(lhs) != std.ascii.toLower(rhs)) return false;
    }
    return true;
}

fn extractPluginField(allocator: std.mem.Allocator, plugin: []const u8, key: []const u8) ?[]u8 {
    var parts = std.mem.splitScalar(u8, plugin, ';');
    _ = parts.next();
    while (parts.next()) |part| {
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse continue;
        if (!std.mem.eql(u8, part[0..eq], key)) continue;
        return allocator.dupe(u8, part[eq + 1 ..]) catch null;
    }
    return null;
}

fn countUriSchemes(map: *std.StringHashMap(usize), content: []const u8) struct { total_lines: usize, scheme_total: usize } {
    var lines = std.mem.tokenizeAny(u8, content, "\r\n");
    var total: usize = 0;
    var scheme_total: usize = 0;
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t");
        if (line.len == 0 or line[0] == '#') continue;
        total += 1;
        const scheme = detectScheme(line) orelse continue;
        if (!isSupportedScheme(scheme)) continue;
        const entry = map.getOrPut(scheme) catch continue;
        if (!entry.found_existing) entry.value_ptr.* = 0;
        entry.value_ptr.* += 1;
        scheme_total += 1;
    }
    return .{ .total_lines = total, .scheme_total = scheme_total };
}

test "inspect base64 uri lines" {
    const allocator = std.testing.allocator;
    const src = "c3M6Ly9ZV1Z6TFRJMU5pMW5ZMjA2Y0dGemN6QkFaWGhoYlhCc1pTNWpiMjA2TkRReg09I05vZGU=\n";
    const info = try detectContentInfo(allocator, src);
    defer allocator.free(info.content);
    try std.testing.expectEqual(InputKind.base64_uri_lines, info.kind);
}

test "inspect malformed base64 uri lines with trailing char" {
    const allocator = std.testing.allocator;
    const src = "c3M6Ly9ZV1Z6TFRJMU5pMW5ZMjA2Y0dGemN6QkFaWGhoYlhCc1pTNWpiMjA2TkRReg09I05vZGU=o\n";
    const info = try detectContentInfo(allocator, src);
    defer allocator.free(info.content);
    try std.testing.expectEqual(InputKind.base64_uri_lines, info.kind);
}

test "Naive URI decodes username and password exactly once" {
    const allocator = std.testing.allocator;
    const options = Options{ .command = .parse_uri_lines, .format = .fancyss };
    for ([_][]const u8{ "naive+https", "naive+quic" }) |scheme| {
        const uri = try std.fmt.allocPrint(allocator, "{s}://%20u%40%3A+%2541%20:%20p%3A%40%2B%2525%20%20%27%20@[2001:db8::1]:8443/#test", .{scheme});
        defer allocator.free(uri);
        var node = try parseNaive(allocator, scheme, uri, options);
        defer node.deinit(allocator);
        try std.testing.expectEqualStrings(" u@:+%41 ", node.username.?);
        try std.testing.expectEqualStrings(" p:@+%25  ' ", node.password.?);
        try std.testing.expectEqualStrings("2001:db8::1", node.server);
        try std.testing.expectEqual(@as(u16, 8443), node.port);
    }
}

test "Xray form query objects survive VLESS and VMess AEAD imports" {
    const allocator = std.testing.allocator;
    const query = "id@host:443?type=splithttp&mode=stream-up&extra=%7B%22headers%22:%7B%22x%22:%22A+%2B+B%26%23%3D%22%7D,%22n%22:9007199254740993%7D&fm=%7B%22udp%22:[],%22v%22:null%7D";
    const options = Options{ .command = .parse_uri_lines, .format = .fancyss };
    for ([_][]const u8{ "vless", "vmess" }) |scheme| {
        const uri = try std.fmt.allocPrint(allocator, "{s}://{s}", .{ scheme, query });
        defer allocator.free(uri);
        var node = try parseVlessLike(allocator, scheme, uri, options);
        defer node.deinit(allocator);
        try std.testing.expectEqualStrings("xhttp", node.network.?);
        try std.testing.expectEqualStrings("{\"headers\":{\"x\":\"A + B&#=\"},\"n\":9007199254740993}", node.xhttp_extra.?);
        try std.testing.expectEqualStrings("{\"udp\":[],\"v\":null}", node.finalmask.?);
        if (std.mem.eql(u8, scheme, "vmess")) try std.testing.expect(isVmessPlainUri(node));
    }
    try std.testing.expectError(error.InvalidUri, parseVlessLike(allocator, "vless", "vless://u@host:443?type=xhttp&extra=[]", options));
    try std.testing.expectError(error.InvalidUri, parseVlessLike(allocator, "vless", "vless://u@host:443?type=tcp&fm=%7B", options));
}

test "TUIC relay URI preserves typed options and escaped credentials" {
    const allocator = std.testing.allocator;
    const options = Options{ .command = .parse_uri_lines };
    const link = "tuic://uuid:p%2541+%2B%40%3A@[2001:db8::1]:8443?udp-relay-mode=QUIC&congestion-controller=new_reno&alpn=h3%2Cfoo&sni=cert.test&disable-sni=0&reduce-rtt=1&allowInsecure=1";
    var node = try parseTuic(allocator, link, options);
    defer node.deinit(allocator);
    const encoded = try buildTuicJsonBase64Alloc(allocator, node, options);
    defer allocator.free(encoded);
    const raw = try decodeBase64SmartAlloc(allocator, encoded);
    defer allocator.free(raw);
    var config = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer config.deinit();
    const relay = config.value.object.get("relay").?.object;
    try std.testing.expectEqualStrings("[2001:db8::1]:8443", relay.get("server").?.string);
    try std.testing.expectEqualStrings("p%41++@:", relay.get("password").?.string);
    try std.testing.expectEqualStrings("cert.test", relay.get("sni").?.string);
    try std.testing.expectEqualStrings("quic", relay.get("udp_relay_mode").?.string);
    try std.testing.expectEqualStrings("newreno", relay.get("congestion_control").?.string);
    try std.testing.expectEqual(@as(usize, 2), relay.get("alpn").?.array.items.len);
    try std.testing.expect(relay.get("skip_cert_verify").?.bool and relay.get("zero_rtt_handshake").?.bool);
    try std.testing.expect(!relay.get("disable_sni").?.bool and !relay.contains("ip"));

    var defaults = try parseTuic(allocator, "tuic://host/?uuid=id&token=p%2B%25", options);
    defer defaults.deinit(allocator);
    try std.testing.expectEqualStrings("p+%", defaults.password.?);
    try std.testing.expect(defaults.zero_rtt_handshake == null and defaults.udp_relay_mode == null);
    try std.testing.expectError(error.InvalidUri, parseTuic(allocator, "tuic://id:p@host?udp_relay_mode=invalid", options));
    try std.testing.expectError(error.InvalidUri, parseTuic(allocator, "tuic://id:p@host?allow_insecure=invalid", options));
}

test "Hysteria2 authority and mport preserve ports and hopping interval" {
    const allocator = std.testing.allocator;
    const options: Options = .{ .command = .parse_uri_lines };
    const cases = [_]struct { uri: []const u8, ports: []const u8, first: u16, interval: ?u31 }{
        .{ .uri = "hy2://auth@host", .ports = "443", .first = 443, .interval = null },
        .{ .uri = "hy2://auth@host:446/#single", .ports = "446", .first = 446, .interval = null },
        .{ .uri = "hy2://auth@host:440-449/?hopInterval=7s", .ports = "440-449", .first = 440, .interval = 7 },
        .{ .uri = "hy2://auth@host:58888:59388/#colon-authority", .ports = "58888-59388", .first = 58888, .interval = null },
        .{ .uri = "hy2://auth@host:443/?mport=58888:59388", .ports = "58888-59388", .first = 58888, .interval = null },
        .{ .uri = "hy2://auth@host:443/?mport=443/58888:59388", .ports = "443,58888-59388", .first = 443, .interval = null },
        .{ .uri = "hy2://auth@[2001:db8::1]:58888:59388/#ipv6-colon", .ports = "58888-59388", .first = 58888, .interval = null },
        .{ .uri = "hy2://auth@[2001:db8::1]:443/?mport=557%2C560-569&hop-interval=8", .ports = "557,560-569", .first = 557, .interval = 8 },
    };
    for (cases) |case| {
        var node = try parseHy2(allocator, "hy2", case.uri, options);
        defer node.deinit(allocator);
        try std.testing.expectEqualStrings(case.ports, node.hy2_ports.?);
        try std.testing.expectEqual(case.first, node.port);
        try std.testing.expectEqual(case.interval, node.hy2_hop_interval);
    }
    try std.testing.expectError(error.InvalidUri, parseHy2(allocator, "hy2", "hy2://auth@host:50-40", options));
    try std.testing.expectError(error.InvalidUri, parseHy2(allocator, "hy2", "hy2://auth@host:443/?hopInterval=4s", options));
}

test "parse ss link" {
    const allocator = std.testing.allocator;
    const line = "ss://YWVzLTI1Ni1nY206cGFzczBAZXhhbXBsZS5jb206NDQz#Node";
    var node = try parseSs(allocator, line, .{ .command = .parse_uri_lines });
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("ss", node.scheme);
    try std.testing.expectEqualStrings("Node", node.name);
    try std.testing.expectEqualStrings("example.com", node.server);
    try std.testing.expectEqual(@as(u16, 443), node.port);
}

test "parse ss link with amp group" {
    const allocator = std.testing.allocator;
    const line = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTo3YTNhOGI5Mi1kNjY1LTQ3MmQtYWZjNy00Y2IyNzZhZTYxMjA@abb9f910fc9f4ababffb16db3cfd972e.ss03.net:22350&group=c3NMaW5rcw==#Expire%3A%202026-08-30";
    var node = parseSs(allocator, line, .{ .command = .parse_uri_lines }) catch |err| {
        std.debug.print("parse ss amp group err={s}\n", .{@errorName(err)});
        return err;
    };
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("ss", node.scheme);
    try std.testing.expectEqualStrings("Expire: 2026-08-30", node.name);
    try std.testing.expectEqualStrings("abb9f910fc9f4ababffb16db3cfd972e.ss03.net", node.server);
    try std.testing.expectEqual(@as(u16, 22350), node.port);
}

test "parse ss link with plugin query" {
    const allocator = std.testing.allocator;
    const line = "ss://YWVzLTEyOC1nY206N2EzYThiOTItZDY2NS00NzJkLWFmYzctNGNiMjc2YWU2MTIw@abb9f910fc9f4ababffb16db3cfd972e.ss03.net:22401/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dltsbdy.gtimg.com&group=c3NMaW5rcw==#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001%20%5Bobfs%5D";
    var node = parseSs(allocator, line, .{ .command = .parse_uri_lines }) catch |err| {
        std.debug.print("parse ss plugin err={s}\n", .{@errorName(err)});
        return err;
    };
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("ss", node.scheme);
    try std.testing.expectEqualStrings("🇭🇰 香港 01 [obfs]", node.name);
    try std.testing.expectEqualStrings("abb9f910fc9f4ababffb16db3cfd972e.ss03.net", node.server);
    try std.testing.expectEqual(@as(u16, 22401), node.port);
}

test "parse ss link with inline base64 remark cesu8" {
    const allocator = std.testing.allocator;
    const line = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTo3YTNhOGI5Mi1kNjY1LTQ3MmQtYWZjNy00Y2IyNzZhZTYxMjBAYWJiOWY5MTBmYzlmNGFiYWJmZmIxNmRiM2NmZDk3MmUuc3MwMy5uZXQ6MjIzOTIj7aC87bet7aC87bewIOmmmea4ryAxMQ==";
    var node = parseSs(allocator, line, .{ .command = .parse_uri_lines }) catch |err| {
        std.debug.print("parse ss inline remark err={s}\n", .{@errorName(err)});
        return err;
    };
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("ss", node.scheme);
    try std.testing.expectEqualStrings("🇭🇰 香港 11", node.name);
    try std.testing.expectEqualStrings("abb9f910fc9f4ababffb16db3cfd972e.ss03.net", node.server);
    try std.testing.expectEqual(@as(u16, 22392), node.port);
}

test "parse vless link" {
    const allocator = std.testing.allocator;
    const line = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&host=cdn.example.com&path=%2Fws&sni=tls.example.com&encryption=mlkem768x25519plus.native.0rtt.test#VLESS";
    var node = try parseVlessLike(allocator, "vless", line, .{ .command = .parse_uri_lines });
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("vless", node.scheme);
    try std.testing.expectEqualStrings("VLESS", node.name);
    try std.testing.expectEqualStrings("example.com", node.server);
    try std.testing.expectEqual(@as(u16, 443), node.port);
    try std.testing.expectEqualStrings("mlkem768x25519plus.native.0rtt.test", node.method.?);
}

test "parse vmess link" {
    const allocator = std.testing.allocator;
    const payload =
        "eyJ2IjoiMiIsInBzIjoiVk1FU1MiLCJhZGQiOiJleGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTExMTEtMTExMS0xMTExLTExMTExMTExMTExMSIsImFpZCI6IjAiLCJuZXQiOiJ3cyIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIn0=";
    const line = try std.fmt.allocPrint(allocator, "vmess://{s}", .{payload});
    defer allocator.free(line);
    var node = try parseVmess(allocator, line, .{ .command = .parse_uri_lines });
    defer node.deinit(allocator);
    try std.testing.expectEqualStrings("vmess", node.scheme);
    try std.testing.expectEqualStrings("VMESS", node.name);
    try std.testing.expectEqualStrings("example.com", node.server);
}

test "subscription owns URI nodes with an explicit and a default group" {
    const allocator = std.testing.allocator;
    const sample = "ss://aes-128-gcm:pass@example.org:443/?group=bGluaw==#ss\n" ++
        "naive+https://u:p@example.com/#naive\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines, .group = "default" });
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), result.valid_lines);
    try std.testing.expectEqualStrings("link", result.nodes.items[0].group.?);
    try std.testing.expectEqualStrings("default", result.nodes.items[1].group.?);
}

test "subscription releases nodes when a later Clash block fails" {
    const sample = "proxies:\n" ++
        "  - {name: first, type: anytls, server: example.com, port: 443, password: test}\n" ++
        "  - {name: unfinished\n";
    try std.testing.expectError(error.InvalidUri, parseSubscription(std.testing.allocator, sample, .{ .command = .parse_uri_lines }));
}

test "Clash result owns all node fields across allocation failures" {
    const S = struct {
        fn parse(allocator: std.mem.Allocator) !void {
            const sample = "proxies:\n" ++
                "  - {name: first, type: anytls, server: example.com, port: 443, password: test}\n" ++
                "  - {name: second, type: ss, server: example.org, port: 80, cipher: aes-128-gcm, password: test}\n";
            var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines, .source_tag = "test", .group = "group" });
            defer result.deinit(allocator);
            try std.testing.expectEqual(@as(usize, 2), result.nodes.items.len);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, S.parse, .{});
}

test "parse clash yaml ss2022 flow proxy" {
    const allocator = std.testing.allocator;
    const sample =
        "port: 7890\n" ++
        "proxies:\n" ++
        "  - {name: HK-SS2022, type: ss, server: example.com, port: 443, cipher: 2022-blake3-aes-128-gcm, password: foo:bar, udp: true, tfo: false}\n" ++
        "proxy-groups:\n" ++
        "  - {name: auto, type: select, proxies: [HK-SS2022]}\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines });
    defer result.deinit(allocator);
    try std.testing.expectEqual(InputKind.clash_yaml, result.kind);
    try std.testing.expectEqual(@as(usize, 1), result.nodes.items.len);
    try std.testing.expectEqualStrings("ss", result.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("HK-SS2022", result.nodes.items[0].name);
    try std.testing.expectEqualStrings("2022-blake3-aes-128-gcm", result.nodes.items[0].method.?);
    try std.testing.expectEqualStrings("foo:bar", result.nodes.items[0].password.?);
}

test "parse clash yaml ss obfs block proxy" {
    const allocator = std.testing.allocator;
    const sample =
        "proxies:\n" ++
        "  - name: HK-SS-OBFS\n" ++
        "    type: ss\n" ++
        "    server: obfs.example.com\n" ++
        "    port: 8443\n" ++
        "    cipher: aes-128-gcm\n" ++
        "    password: pass123\n" ++
        "    plugin: obfs\n" ++
        "    plugin-opts:\n" ++
        "      mode: tls\n" ++
        "      host: cdn.example.com\n" ++
        "rules:\n" ++
        "  - MATCH,DIRECT\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines });
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), result.nodes.items.len);
    try std.testing.expectEqualStrings("ss", result.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("tls", result.nodes.items[0].obfs.?);
    try std.testing.expectEqualStrings("cdn.example.com", result.nodes.items[0].obfs_host.?);
}

test "parse clash yaml trojan ws block proxy" {
    const allocator = std.testing.allocator;
    const sample =
        "proxies:\n" ++
        "  - name: HK-TROJAN-WS\n" ++
        "    type: trojan\n" ++
        "    server: trojan.example.com\n" ++
        "    port: 443\n" ++
        "    password: trojan-pass\n" ++
        "    sni: tls.example.com\n" ++
        "    skip-cert-verify: true\n" ++
        "    network: ws\n" ++
        "    ws-opts:\n" ++
        "      path: /ws\n" ++
        "      headers:\n" ++
        "        Host: ws.example.com\n" ++
        "proxy-groups:\n" ++
        "  - name: test\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines });
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), result.nodes.items.len);
    try std.testing.expectEqualStrings("trojan", result.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("trojan-pass", result.nodes.items[0].password.?);
    try std.testing.expectEqualStrings("tls.example.com", result.nodes.items[0].sni.?);
    try std.testing.expectEqualStrings("ws", result.nodes.items[0].network.?);
    try std.testing.expectEqualStrings("/ws", result.nodes.items[0].path.?);
    try std.testing.expectEqualStrings("ws.example.com", result.nodes.items[0].host.?);
    try std.testing.expectEqual(true, result.nodes.items[0].allow_insecure.?);
}

test "parse clash yaml anytls flow proxy" {
    const allocator = std.testing.allocator;
    const sample =
        "proxies:\n" ++
        "  - {name: HK-ANYTLS, type: anytls, server: any.example.com, port: 443, password: pass:word, sni: tls.example.com, skip-cert-verify: true}\n" ++
        "proxy-groups:\n" ++
        "  - {name: auto, type: select, proxies: [HK-ANYTLS]}\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines });
    defer result.deinit(allocator);
    try std.testing.expectEqual(InputKind.clash_yaml, result.kind);
    try std.testing.expectEqual(@as(usize, 1), result.nodes.items.len);
    try std.testing.expectEqualStrings("anytls", result.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("HK-ANYTLS", result.nodes.items[0].name);
    try std.testing.expectEqualStrings("any.example.com", result.nodes.items[0].server);
    try std.testing.expectEqual(@as(u16, 443), result.nodes.items[0].port);
    try std.testing.expectEqualStrings("pass:word", result.nodes.items[0].password.?);
    try std.testing.expectEqualStrings("tls.example.com", result.nodes.items[0].sni.?);
    try std.testing.expectEqual(true, result.nodes.items[0].allow_insecure.?);
}

test "parse clash yaml anytls block proxy" {
    const allocator = std.testing.allocator;
    const sample =
        "proxies:\n" ++
        "  - name: US-ANYTLS\n" ++
        "    type: anytls\n" ++
        "    server: any-us.example.com\n" ++
        "    port: 8443\n" ++
        "    password: any-pass\n" ++
        "    sni: any-sni.example.com\n" ++
        "    skip-cert-verify: false\n" ++
        "rules:\n" ++
        "  - MATCH,DIRECT\n";
    var result = try parseSubscription(allocator, sample, .{ .command = .parse_uri_lines });
    defer result.deinit(allocator);
    try std.testing.expectEqual(InputKind.clash_yaml, result.kind);
    try std.testing.expectEqual(@as(usize, 1), result.nodes.items.len);
    try std.testing.expectEqualStrings("anytls", result.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("US-ANYTLS", result.nodes.items[0].name);
    try std.testing.expectEqualStrings("any-us.example.com", result.nodes.items[0].server);
    try std.testing.expectEqual(@as(u16, 8443), result.nodes.items[0].port);
    try std.testing.expectEqualStrings("any-pass", result.nodes.items[0].password.?);
    try std.testing.expectEqualStrings("any-sni.example.com", result.nodes.items[0].sni.?);
    try std.testing.expectEqual(false, result.nodes.items[0].allow_insecure.?);
}

test "detect text error payloads" {
    try std.testing.expect(looksLikeTextError("pass wrong"));
    try std.testing.expect(looksLikeTextError("Unisset or Uncorrect Token"));
    try std.testing.expect(looksLikeTextError("INVALID SERVICE"));
    try std.testing.expect(looksLikeTextError("Not Active"));
    try std.testing.expect(looksLikeTextError("Link not found"));
    try std.testing.expect(looksLikeTextError("This API URL is obsolete and can no longer be used."));
    try std.testing.expect(looksLikeTextError("产品状态异常 !\n Your service is not under normal status, please submit ticket !"));
}

test "detect content info classifications" {
    const allocator = std.testing.allocator;
    {
        const info = try detectContentInfo(allocator, "pass wrong");
        defer allocator.free(info.content);
        try std.testing.expectEqual(InputKind.text_error, info.kind);
    }
    {
        const info = try detectContentInfo(allocator, "<!DOCTYPE html><html><title>Sign in ・ Cloudflare Access</title></html>");
        defer allocator.free(info.content);
        try std.testing.expectEqual(InputKind.html_login, info.kind);
    }
    {
        const info = try detectContentInfo(allocator, "<html><head><script>window.onload=function(){window.location.href=\"/lander?sub=1\"}</script></head></html>");
        defer allocator.free(info.content);
        try std.testing.expectEqual(InputKind.html_redirect, info.kind);
    }
    {
        const info = try detectContentInfo(allocator, "port: 7890\nsocks-port: 7891\nproxies:\n  - {name: test, type: vmess}");
        defer allocator.free(info.content);
        try std.testing.expectEqual(InputKind.clash_yaml, info.kind);
    }
}

test "detect clash style profile yaml" {
    const allocator = std.testing.allocator;
    const sample =
        "\xEF\xBB\xBFport: 7890\n" ++
        "socks-port: 7891\n" ++
        "redir-port: 7892\n" ++
        "allow-lan: false\n" ++
        "mode: rule\n" ++
        "log-level: info\n" ++
        "external-controller: '127.0.0.1:9090'\n" ++
        "secret: ''\n\n" ++
        "proxies:\n" ++
        "  - name: Shadowsocks\n" ++
        "    type: socks5\n" ++
        "    server: 127.0.0.1\n" ++
        "    port: 1080\n\n" ++
        "rule:\n" ++
        "  - 'MATCH,DIRECT'\n";
    try std.testing.expect(looksLikeClashYaml(trimBom(sample)));
    const info = try detectContentInfo(allocator, sample);
    defer allocator.free(info.content);
    try std.testing.expectEqual(InputKind.clash_yaml, info.kind);
}

test "extract html redirect target" {
    const allocator = std.testing.allocator;
    {
        const value = try extractHtmlRedirectTargetAlloc(allocator, "<html><script>window.location.replace('https://example.com/sub?token=1')</script></html>");
        defer if (value) |v| allocator.free(v);
        try std.testing.expectEqualStrings("https://example.com/sub?token=1", value.?);
    }
    {
        const value = try extractHtmlRedirectTargetAlloc(allocator, "<html><script>window.onload=function(){window.location.href=\"/lander?sub=3\"}</script></html>");
        defer if (value) |v| allocator.free(v);
        try std.testing.expectEqualStrings("/lander?sub=3", value.?);
    }
    {
        const value = try extractHtmlRedirectTargetAlloc(allocator, "<html><script>var redirect_link = 'https:\\/\\/bigairport.icu\\/api\\/v1\\/client\\/subscribe?token=1\\u0026js=2';</script></html>");
        defer if (value) |v| allocator.free(v);
        try std.testing.expectEqualStrings("https://bigairport.icu/api/v1/client/subscribe?token=1&js=2", value.?);
    }
}

test "XDRIVE links give redacted physical line numbers and keep mixed subscriptions" {
    const allocator = std.testing.allocator;
    const sample = "\r\n# comment\r\n" ++
        "vless://u@host:443?t%79pe=%58drive&encryption=NONE#secret-remark\r\n\r\n" ++
        "VLESS://account-secret@[2001:db8::1]:443?TYPE=xDRIVE&encryption=secret-key&xdriveSettings=credential&mux=1\n" ++
        "vless://regular@example.org:443?type=tcp#contains-?type=xdrive";
    const encoded = try allocator.alloc(u8, std.base64.standard.Encoder.calcSize(sample.len));
    defer allocator.free(encoded);
    _ = std.base64.standard.Encoder.encode(encoded, sample);
    for ([_][]const u8{ sample, encoded }) |payload| {
        var result = try parseSubscription(allocator, payload, .{ .command = .parse_uri_lines });
        defer result.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), result.valid_lines);
        try std.testing.expectEqual(@as(usize, 1), result.invalid_lines);
        try std.testing.expectEqual(@as(usize, 2), result.ignored_lines);
        try std.testing.expectEqualStrings("regular", result.nodes.items[0].uuid.?);
        try std.testing.expectEqual(@as(usize, 2), result.xdrive_skips.items.len);
        var notices = std.Io.Writer.Allocating.init(allocator);
        defer notices.deinit();
        for (result.xdrive_skips.items) |notice| try notice.write(&notices.writer);
        try std.testing.expectEqualStrings(
            "XDRIVE 第 3 行已跳过。链接缺少 encryption xdriveSettings mux。请使用完整客户端出站 JSON 或 XDRIVE 表单。\n" ++
                "XDRIVE 第 5 行已跳过。当前无法无损导入此 URI 扩展。请使用完整客户端出站 JSON 或 XDRIVE 表单。\n",
            notices.written(),
        );
    }
}

test "XDRIVE requires an explicit authority and ignores transport names in fragments" {
    const no_user = xdriveSkip("vless://host:443?type=xdrive", 1).?;
    try std.testing.expect(no_user.missing.contains(.UUID));
    try std.testing.expect(!no_user.missing.contains(.@"地址/端口"));
    for ([_][]const u8{ "host", ":443", "host:0", "host:65536", "[]:443", "[::1]" }) |hp| {
        const line = try std.fmt.allocPrint(std.testing.allocator, "vless://u@{s}?type=xdrive", .{hp});
        defer std.testing.allocator.free(line);
        try std.testing.expect(xdriveSkip(line, 1).?.missing.contains(.@"地址/端口"));
    }
    try std.testing.expect(xdriveSkip("vless://u@host:443#remark?type=xdrive", 1) == null);
}

test "Xray fancyss records contain storage defaults and keep explicit transport values" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "2" };
    for ([_]struct { uri: []const u8, grpc: []const u8, xhttp: []const u8, tcp: []const u8, aid: []const u8 }{
        .{ .uri = "vless://u@host:443#one", .grpc = "gun", .xhttp = "auto", .tcp = "none", .aid = "0" },
        .{ .uri = "vless://u@host:443?type=grpc&mode=multi", .grpc = "multi", .xhttp = "auto", .tcp = "none", .aid = "0" },
        .{ .uri = "vless://u@host:443?type=xhttp&mode=stream-up", .grpc = "gun", .xhttp = "stream-up", .tcp = "none", .aid = "0" },
        .{ .uri = "vmess://u@host:443?type=tcp&headerType=http&alterId=3", .grpc = "gun", .xhttp = "auto", .tcp = "http", .aid = "3" },
    }) |case| {
        var node = try parseLine(a, case.uri, opts);
        defer node.deinit(a);
        const json = (try buildFancyssNodeJsonAlloc(a, node, opts)).?;
        defer a.free(json);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqualStrings(case.grpc, obj.get("xray_grpc_mode").?.string);
        try std.testing.expectEqualStrings(case.xhttp, obj.get("xray_xhttp_mode").?.string);
        try std.testing.expectEqualStrings(case.aid, obj.get("xray_alterid").?.string);
        try std.testing.expectEqualStrings(case.tcp, obj.get("xray_headtype_tcp").?.string);
        try std.testing.expectEqualStrings("none", obj.get("xray_headtype_kcp").?.string);
        try std.testing.expectEqualStrings("none", obj.get("xray_headtype_quic").?.string);
    }
}

test "yamlUnquoteAlloc decodes \\U, \\u surrogate pairs, and \\x escapes in Clash YAML" {
    const a = std.testing.allocator;
    {
        const s = try yamlUnquoteAlloc(a, "\"\\U0001F1E8\\U0001F1E6 加拿大 01\"");
        defer a.free(s);
        try std.testing.expectEqualStrings("🇨🇦 加拿大 01", s);
    }
    {
        const s = try yamlUnquoteAlloc(a, "\"\\U0001F1ED\\U0001F1F0 香港 01\"");
        defer a.free(s);
        try std.testing.expectEqualStrings("🇭🇰 香港 01", s);
    }
    {
        const s = try yamlUnquoteAlloc(a, "\"\\uD83C\\uDDE8\\uD83C\\uDDE6 加拿大\"");
        defer a.free(s);
        try std.testing.expectEqualStrings("🇨🇦 加拿大", s);
    }
    {
        const s = try yamlUnquoteAlloc(a, "\"\\u4E2D\\u6587 \\x41\"");
        defer a.free(s);
        try std.testing.expectEqualStrings("中文 A", s);
    }
}

test "clash YAML cert-pin fingerprint sets allow_insecure without clobbering client-fingerprint" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines };
    {
        var p = ClashProxy{};
        defer p.deinit(a);
        try assignClashProxyScalar(a, &p, .root, "name", "'HK01'");
        try assignClashProxyScalar(a, &p, .root, "type", "anytls");
        try assignClashProxyScalar(a, &p, .root, "server", "example.com");
        try assignClashProxyScalar(a, &p, .root, "port", "443");
        try assignClashProxyScalar(a, &p, .root, "password", "pass123");
        try assignClashProxyScalar(a, &p, .root, "skip-cert-verify", "false");
        try assignClashProxyScalar(a, &p, .root, "client-fingerprint", "firefox");
        try assignClashProxyScalar(a, &p, .root, "fingerprint", "'33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87'");
        var node = try clashProxyToNormalizedNode(a, p, opts);
        defer node.deinit(a);
        try std.testing.expectEqual(false, node.allow_insecure.?);
        try std.testing.expectEqualStrings("33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87", node.public_key.?);
    }
    {
        var p = ClashProxy{};
        defer p.deinit(a);
        try assignClashProxyScalar(a, &p, .root, "name", "'JP01'");
        try assignClashProxyScalar(a, &p, .root, "type", "anytls");
        try assignClashProxyScalar(a, &p, .root, "server", "example.com");
        try assignClashProxyScalar(a, &p, .root, "port", "443");
        try assignClashProxyScalar(a, &p, .root, "password", "pass123");
        try assignClashProxyScalar(a, &p, .root, "skip-cert-verify", "false");
        try assignClashProxyScalar(a, &p, .root, "client-fingerprint", "ios");
        var node = try clashProxyToNormalizedNode(a, p, opts);
        defer node.deinit(a);
        try std.testing.expectEqual(false, node.allow_insecure.?);
    }
    {
        var p = ClashProxy{};
        defer p.deinit(a);
        try assignClashProxyScalar(a, &p, .root, "name", "'TJ01'");
        try assignClashProxyScalar(a, &p, .root, "type", "trojan");
        try assignClashProxyScalar(a, &p, .root, "server", "example.com");
        try assignClashProxyScalar(a, &p, .root, "port", "443");
        try assignClashProxyScalar(a, &p, .root, "password", "pass123");
        try assignClashProxyScalar(a, &p, .root, "skip-cert-verify", "false");
        try assignClashProxyScalar(a, &p, .root, "client-fingerprint", "chrome");
        try assignClashProxyScalar(a, &p, .root, "fingerprint", "'33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87'");
        var node = try clashProxyToNormalizedNode(a, p, opts);
        defer node.deinit(a);
        try std.testing.expectEqualStrings("chrome", node.fingerprint.?);
        try std.testing.expectEqual(true, node.allow_insecure.?);
    }
}

test "clash YAML parses all fancyss protocols (ssr, vmess, vless, hysteria2, tuic)" {
    const a = std.testing.allocator;
    const yaml =
        \\proxies:
        \\  - name: "SSR-01"
        \\    type: ssr
        \\    server: ssr.example.com
        \\    port: 8388
        \\    cipher: aes-256-cfb
        \\    password: plain-ssr-pass
        \\    protocol: auth_aes128_md5_compatible
        \\    protocol-param: "123:abc"
        \\    obfs: tls1.2_ticket_auth_compatible
        \\    obfs-param: cdn.example.com
        \\  - name: "VMess-WS"
        \\    type: vmess
        \\    server: vmess.example.com
        \\    port: 443
        \\    uuid: 11111111-2222-3333-4444-555555555555
        \\    alterId: 0
        \\    cipher: auto
        \\    tls: true
        \\    servername: sni.vmess.example.com
        \\    skip-cert-verify: true
        \\    network: ws
        \\    ws-opts:
        \\      headers:
        \\        Host: ws.vmess.example.com
        \\      path: /ws-path
        \\  - name: "VLESS-REALITY"
        \\    type: vless
        \\    server: vless.example.com
        \\    port: 443
        \\    uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
        \\    flow: xtls-rprx-vision
        \\    tls: true
        \\    servername: www.microsoft.com
        \\    client-fingerprint: chrome
        \\    reality-opts:
        \\      public-key: pubkey123456
        \\      short-id: ab12cd34
        \\  - { name: "VLESS-XHTTP", type: vless, server: xh.example.com, port: 443, uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, tls: true, servername: xh.example.com, network: xhttp, xhttp-opts: { path: /xh, host: cdn.xh.example.com, mode: packet-up } }
        \\  - name: "Hy2-Hop"
        \\    type: hysteria2
        \\    server: hy2.example.com
        \\    port: 443
        \\    ports: 58888:59388
        \\    hop-interval: 20s
        \\    password: hy2-secret
        \\    sni: hy2.example.com
        \\    obfs: salamander
        \\    obfs-password: obfs-secret
        \\    skip-cert-verify: false
        \\  - name: "TUIC-V5"
        \\    type: tuic
        \\    server: tuic.example.com
        \\    port: 8443
        \\    uuid: 12345678-1234-1234-1234-1234567890ab
        \\    password: tuic-password
        \\    sni: tuic.example.com
        \\    alpn: [h3]
        \\    congestion-controller: bbr
        \\    udp-relay-mode: native
        \\    reduce-rtt: true
        \\    disable-sni: false
        \\    skip-cert-verify: true
        \\
    ;

    var res = try parseSubscription(a, yaml, .{ .command = .parse_uri_lines });
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 6), res.nodes.items.len);

    // 0: SSR (password must be base64-encoded for fancyss type=1)
    const ssr = res.nodes.items[0];
    try std.testing.expectEqualStrings("ssr", ssr.scheme);
    try std.testing.expectEqualStrings("cGxhaW4tc3NyLXBhc3M=", ssr.password.?);
    try std.testing.expectEqualStrings("auth_aes128_md5", ssr.protocol.?);
    try std.testing.expectEqualStrings("tls1.2_ticket_auth", ssr.obfs.?);
    try std.testing.expectEqualStrings("123:abc", ssr.protocol_param.?);
    try std.testing.expectEqualStrings("cdn.example.com", ssr.obfs_host.?);

    // 1: VMess-WS (headers BEFORE path inside ws-opts!)
    const vmess = res.nodes.items[1];
    try std.testing.expectEqualStrings("vmess", vmess.scheme);
    try std.testing.expectEqualStrings("ws", vmess.network.?);
    try std.testing.expectEqualStrings("ws.vmess.example.com", vmess.host.?);
    try std.testing.expectEqualStrings("/ws-path", vmess.path.?);
    try std.testing.expectEqualStrings("tls", vmess.security.?);
    try std.testing.expectEqual(true, vmess.allow_insecure.?);

    // 2: VLESS-REALITY
    const vless = res.nodes.items[2];
    try std.testing.expectEqualStrings("vless", vless.scheme);
    try std.testing.expectEqualStrings("reality", vless.security.?);
    try std.testing.expectEqualStrings("xtls-rprx-vision", vless.flow.?);
    try std.testing.expectEqualStrings("pubkey123456", vless.public_key.?);
    try std.testing.expectEqualStrings("ab12cd34", vless.short_id.?);
    try std.testing.expectEqualStrings("chrome", vless.fingerprint.?);

    // 3: VLESS-XHTTP inline flow map
    const vx = res.nodes.items[3];
    try std.testing.expectEqualStrings("vless", vx.scheme);
    try std.testing.expectEqualStrings("xhttp", vx.network.?);
    try std.testing.expectEqualStrings("/xh", vx.path.?);
    try std.testing.expectEqualStrings("cdn.xh.example.com", vx.host.?);
    try std.testing.expectEqualStrings("packet-up", vx.transport_mode.?);

    // 4: Hy2-Hop with colon port range & hop-interval
    const hy2 = res.nodes.items[4];
    try std.testing.expectEqualStrings("hysteria2", hy2.scheme);
    try std.testing.expectEqual(@as(u16, 58888), hy2.port);
    try std.testing.expectEqualStrings("58888-59388", hy2.hy2_ports.?);
    try std.testing.expectEqual(@as(?u31, 20), hy2.hy2_hop_interval);
    try std.testing.expectEqualStrings("salamander", hy2.obfs.?);
    try std.testing.expectEqualStrings("obfs-secret", hy2.obfs_password.?);

    // 5: TUIC v5
    const tuic = res.nodes.items[5];
    try std.testing.expectEqualStrings("tuic", tuic.scheme);
    try std.testing.expectEqualStrings("12345678-1234-1234-1234-1234567890ab", tuic.uuid.?);
    try std.testing.expectEqualStrings("tuic-password", tuic.password.?);
    try std.testing.expectEqualStrings("bbr", tuic.congestion_control.?);
    try std.testing.expectEqualStrings("native", tuic.udp_relay_mode.?);
    try std.testing.expectEqual(true, tuic.zero_rtt_handshake.?);
    try std.testing.expectEqual(true, tuic.allow_insecure.?);
}

test "parse and emit ALPN h3 for VLESS XHTTP, VMess, Trojan URIs and Clash YAML" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines, .include_raw = true };

    // 1. VLESS XHTTP with alpn=h3
    var vless_node = try parseVlessLike(a, "vless", "vless://11111111-1111-1111-1111-111111111111@xhttp.example.com:443?type=xhttp&security=tls&sni=xhttp.example.com&alpn=h3&path=%2Fxh&mode=auto#XHTTP-H3", opts);
    defer vless_node.deinit(a);
    const vless_json = (try buildFancyssNodeJsonAlloc(a, vless_node, opts)).?;
    defer a.free(vless_json);
    const vless_parsed = try std.json.parseFromSlice(std.json.Value, a, vless_json, .{});
    defer vless_parsed.deinit();
    try std.testing.expectEqualStrings("1", vless_parsed.value.object.get("xray_network_security_alpn_h3").?.string);
    try std.testing.expect(vless_parsed.value.object.get("xray_network_security_alpn_h2") == null);

    // 2. Trojan URI with alpn=h3,h2
    var trojan_node = try parseTrojan(a, "trojan://secret-pw@trojan.example.com:443?sni=trojan.example.com&alpn=h3%2Ch2#Trojan-H3", opts);
    defer trojan_node.deinit(a);
    const trojan_json = (try buildFancyssNodeJsonAlloc(a, trojan_node, opts)).?;
    defer a.free(trojan_json);
    const trojan_parsed = try std.json.parseFromSlice(std.json.Value, a, trojan_json, .{});
    defer trojan_parsed.deinit();
    try std.testing.expectEqualStrings("1", trojan_parsed.value.object.get("trojan_alpn_h3").?.string);
    try std.testing.expectEqualStrings("1", trojan_parsed.value.object.get("trojan_alpn_h2").?.string);
    try std.testing.expect(trojan_parsed.value.object.get("trojan_alpn_http") == null);

    // 3. VMess classic JSON with alpn=h3,http/1.1
    const vmess_payload =
        \\{"v":"2","ps":"VMess-H3","add":"vmess.example.com","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","net":"ws","tls":"tls","sni":"vmess.example.com","alpn":"h3,http/1.1"}
    ;
    const vmess_b64 = try base64EncodeAlloc(a, vmess_payload);
    defer a.free(vmess_b64);
    const vmess_uri = try std.fmt.allocPrint(a, "vmess://{s}", .{vmess_b64});
    defer a.free(vmess_uri);
    var vmess_node = try parseVmess(a, vmess_uri, opts);
    defer vmess_node.deinit(a);
    const vmess_json = (try buildFancyssNodeJsonAlloc(a, vmess_node, opts)).?;
    defer a.free(vmess_json);
    const vmess_parsed = try std.json.parseFromSlice(std.json.Value, a, vmess_json, .{});
    defer vmess_parsed.deinit();
    try std.testing.expectEqualStrings("3", vmess_parsed.value.object.get("type").?.string);
    try std.testing.expectEqualStrings("1", vmess_parsed.value.object.get("v2ray_network_security_alpn_h3").?.string);
    try std.testing.expectEqualStrings("1", vmess_parsed.value.object.get("v2ray_network_security_alpn_http").?.string);

    // 4. Clash YAML trojan with alpn: [h3]
    const yaml =
        \\proxies:
        \\  - name: Clash-Trojan-H3
        \\    type: trojan
        \\    server: trojan.example.com
        \\    port: 443
        \\    password: pw
        \\    alpn:
        \\      - h3
    ;
    var res = try parseSubscription(a, yaml, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
    const clash_json = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[0], opts)).?;
    defer a.free(clash_json);
    const clash_parsed = try std.json.parseFromSlice(std.json.Value, a, clash_json, .{});
    defer clash_parsed.deinit();
    try std.testing.expectEqualStrings("1", clash_parsed.value.object.get("trojan_alpn_h3").?.string);
}

test "SOCKS5 URI and Clash YAML parsing and xray json generation" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines };

    // 1. socks5:// with URL-encoded auth
    var n1 = try parseLine(a, "socks5://alice%40home:p%3Ass@1.2.3.4:1080#Home%20Socks", opts);
    defer n1.deinit(a);
    try std.testing.expectEqualStrings("socks5", n1.scheme);
    try std.testing.expectEqualStrings("Home Socks", n1.name);
    try std.testing.expectEqualStrings("1.2.3.4", n1.server);
    try std.testing.expectEqual(@as(u16, 1080), n1.port);
    try std.testing.expectEqualStrings("alice@home", n1.username.?);
    try std.testing.expectEqualStrings("p:ss", n1.password.?);
    const j1 = (try buildFancyssNodeJsonAlloc(a, n1, opts)).?;
    defer a.free(j1);
    const p1 = try std.json.parseFromSlice(std.json.Value, a, j1, .{});
    defer p1.deinit();
    try std.testing.expectEqualStrings("4", p1.value.object.get("type").?.string);
    try std.testing.expectEqualStrings("socks", p1.value.object.get("xray_prot").?.string);
    try std.testing.expectEqualStrings("1", p1.value.object.get("xray_use_json").?.string);
    const x1_raw = (try maybeDecodeBase64Lossy(a, p1.value.object.get("xray_json").?.string)).?;
    defer a.free(x1_raw);
    try std.testing.expect(std.mem.indexOf(u8, x1_raw, "\"protocol\":\"socks\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, x1_raw, "\"user\":\"alice@home\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, x1_raw, "\"pass\":\"p:ss\"") != null);

    // 2. socks5:// without auth must omit users array
    var n2 = try parseLine(a, "socks5://10.0.0.2:1081#LAN", opts);
    defer n2.deinit(a);
    const j2 = (try buildFancyssNodeJsonAlloc(a, n2, opts)).?;
    defer a.free(j2);
    const p2 = try std.json.parseFromSlice(std.json.Value, a, j2, .{});
    defer p2.deinit();
    const x2_raw = (try maybeDecodeBase64Lossy(a, p2.value.object.get("xray_json").?.string)).?;
    defer a.free(x2_raw);
    try std.testing.expect(std.mem.indexOf(u8, x2_raw, "\"users\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, x2_raw, "\"port\":1081") != null);

    // 3. socks:// with base64 user:pass and IPv6
    const b64_auth = try base64EncodeAlloc(a, "u1:p2");
    defer a.free(b64_auth);
    const uri3 = try std.fmt.allocPrint(a, "socks://{s}@[2001:db8::1]:2080#V6", .{b64_auth});
    defer a.free(uri3);
    var n3 = try parseLine(a, uri3, opts);
    defer n3.deinit(a);
    try std.testing.expectEqualStrings("2001:db8::1", n3.server);
    try std.testing.expectEqual(@as(u16, 2080), n3.port);
    try std.testing.expectEqualStrings("u1", n3.username.?);
    try std.testing.expectEqualStrings("p2", n3.password.?);

    // 3b. socks:// with percent-encoded Base64 padding (%3D) like NodeMatch/v2rayN
    // base64("testuser:testpass1") == "dGVzdHVzZXI6dGVzdHBhc3Mx" -> test "a:b" == "YTpi" -> "ab:cd" == "YWI6Y2Q="
    var n3b = try parseLine(a, "socks://YWI6Y2Q%3D@k.example.net:35266#NODE%2BUS-1", opts);
    defer n3b.deinit(a);
    try std.testing.expectEqualStrings("NODE+US-1", n3b.name);
    try std.testing.expectEqualStrings("k.example.net", n3b.server);
    try std.testing.expectEqual(@as(u16, 35266), n3b.port);
    try std.testing.expectEqualStrings("ab", n3b.username.?);
    try std.testing.expectEqualStrings("cd", n3b.password.?);

    // 3c. socks:// with percent-encoded full Base64 authority (user:pass@host:port)
    // base64("ab:cd@1.2.3.4:1080") == "YWI6Y2RAMi4yLjIuMjoxMDgw" (24 chars); use "ab:cd@1.2.3.4:88" -> "YWI6Y2RAMi4yLjIuMjo4OA==" -> use exact base64EncodeAlloc
    const full_b64_raw = try base64EncodeAlloc(a, "ab:cd@1.2.3.4:88");
    defer a.free(full_b64_raw);
    const full_b64_pct = try std.mem.replaceOwned(u8, a, full_b64_raw, "=", "%3D");
    defer a.free(full_b64_pct);
    const uri3c = try std.fmt.allocPrint(a, "socks://{s}#FullB64", .{full_b64_pct});
    defer a.free(uri3c);
    var n3c = try parseLine(a, uri3c, opts);
    defer n3c.deinit(a);
    try std.testing.expectEqualStrings("1.2.3.4", n3c.server);
    try std.testing.expectEqual(@as(u16, 88), n3c.port);
    try std.testing.expectEqualStrings("ab", n3c.username.?);
    try std.testing.expectEqualStrings("cd", n3c.password.?);

    // 4. Clash YAML type: socks5
    const yaml =
        \\proxies:
        \\  - name: Resi-US
        \\    type: socks5
        \\    server: 8.8.4.4
        \\    port: 12345
        \\    username: resi
        \\    password: secret
    ;
    var res = try parseSubscription(a, yaml, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
    const j4 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[0], opts)).?;
    defer a.free(j4);
    const p4 = try std.json.parseFromSlice(std.json.Value, a, j4, .{});
    defer p4.deinit();
    const x4_raw = (try maybeDecodeBase64Lossy(a, p4.value.object.get("xray_json").?.string)).?;
    defer a.free(x4_raw);
    try std.testing.expect(std.mem.indexOf(u8, x4_raw, "\"address\":\"8.8.4.4\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, x4_raw, "\"port\":12345") != null);
    try std.testing.expect(std.mem.indexOf(u8, x4_raw, "\"user\":\"resi\"") != null);
}

test "parse clash yaml applies top-level hosts overrides and preserves TLS SNI" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines };

    // 1. FlowerCloud-style hosts placed AFTER proxies, plus TLS SNI preservation, inline/block lists, and loopback guard
    const yaml =
        \\dns:
        \\  enable: true
        \\  use-hosts: true
        \\proxies:
        \\  - {name: HK-IEPL, type: ss, server: fd025gz0-c617.aws-agent.org, port: 12002, cipher: aes-128-gcm, password: secret, plugin: obfs, plugin-opts: {mode: http, host: 0613255e18.m.ctrip.com}}
        \\  - {name: TJ-NoSNI, type: trojan, server: tj.alias.example.com, port: 443, password: pass}
        \\  - {name: TJ-WithSNI, type: trojan, server: tj.alias.example.com, port: 443, password: pass, sni: explicit.sni.example.com}
        \\  - {name: VLESS-List, type: vless, server: list.alias.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true}
        \\  - {name: Blocked-Host, type: ss, server: ads.example.com, port: 8388, cipher: aes-128-gcm, password: p}
        \\hosts:
        \\  fd025gz0-c617.aws-agent.org: b36d5gz0-2ac1.apt-agent.org
        \\  tj.alias.example.com: [2001:db8::1, 119.147.195.215]
        \\  list.alias.example.com:
        \\    - real.edge.example.net
        \\  ads.example.com: 0.0.0.0
    ;
    var res = try parseSubscription(a, yaml, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 5), res.nodes.items.len);

    // SS node rewritten to apt-agent.org, obfs host preserved
    try std.testing.expectEqualStrings("b36d5gz0-2ac1.apt-agent.org", res.nodes.items[0].server);
    try std.testing.expectEqualStrings("0613255e18.m.ctrip.com", res.nodes.items[0].obfs_host.?);

    // Trojan without SNI: server rewritten to IPv4 (preferred over IPv6), original domain preserved in sni
    try std.testing.expectEqualStrings("119.147.195.215", res.nodes.items[1].server);
    try std.testing.expectEqualStrings("tj.alias.example.com", res.nodes.items[1].sni.?);

    // Trojan with explicit SNI: explicit SNI kept intact
    try std.testing.expectEqualStrings("119.147.195.215", res.nodes.items[2].server);
    try std.testing.expectEqualStrings("explicit.sni.example.com", res.nodes.items[2].sni.?);

    // VLESS+TLS with block list target: server rewritten and SNI preserved
    try std.testing.expectEqualStrings("real.edge.example.net", res.nodes.items[3].server);
    try std.testing.expectEqualStrings("list.alias.example.com", res.nodes.items[3].sni.?);

    // 0.0.0.0 blackhole host ignored
    try std.testing.expectEqualStrings("ads.example.com", res.nodes.items[4].server);

    // 2. dns.use-hosts: false disables hosts mapping
    const yaml_disabled =
        \\dns:
        \\  use-hosts: false
        \\proxies:
        \\  - {name: HK-IEPL, type: ss, server: fd025gz0-c617.aws-agent.org, port: 12002, cipher: aes-128-gcm, password: secret}
        \\hosts:
        \\  fd025gz0-c617.aws-agent.org: b36d5gz0-2ac1.apt-agent.org
    ;
    var res2 = try parseSubscription(a, yaml_disabled, opts);
    defer res2.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res2.nodes.items.len);
    try std.testing.expectEqualStrings("fd025gz0-c617.aws-agent.org", res2.nodes.items[0].server);
}

test "normalize raw transport in vmess json and clash yaml" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines };

    // 1. VMess JSON with net: "raw" -> normalized to "tcp"
    const vmess_raw_json =
        \\{"v":"2","ps":"VMess-Raw","add":"raw.example.com","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","net":"raw","type":"http","host":"fake.example.com","path":"/p","tls":"tls"}
    ;
    const vmess_b64 = try base64EncodeAlloc(a, vmess_raw_json);
    defer a.free(vmess_b64);
    const vmess_uri = try std.fmt.allocPrint(a, "vmess://{s}", .{vmess_b64});
    defer a.free(vmess_uri);
    var n_vmess = try parseLine(a, vmess_uri, opts);
    defer n_vmess.deinit(a);
    try std.testing.expectEqualStrings("tcp", n_vmess.network.?);
    try std.testing.expectEqualStrings("http", n_vmess.protocol.?);

    // 2. Clash YAML with network: raw across vless, vmess, trojan
    const yaml =
        \\proxies:
        \\  - {name: VLESS-Raw, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: raw, tls: true}
        \\  - {name: VMess-Raw, type: vmess, server: m.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: raw, tls: true}
        \\  - {name: Trojan-Raw, type: trojan, server: t.example.com, port: 443, password: secret, network: raw}
    ;
    var res = try parseSubscription(a, yaml, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 3), res.nodes.items.len);
    try std.testing.expectEqualStrings("tcp", res.nodes.items[0].network.?);
    try std.testing.expectEqualStrings("tcp", res.nodes.items[1].network.?);
    try std.testing.expect(res.nodes.items[2].network == null);
}

test "percent-decode SIP022 SS2022 and Trojan URI passwords" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines };

    // 1. Plaintext SIP022 SS2022 with %2B, %2F, %3D, %3A in password
    var n1 = try parseLine(a, "ss://2022-blake3-aes-128-gcm:abc%2Bdef%2Fghi%3D%3D%3Ajkl%3D%3D@1.2.3.4:443#SS2022-1", opts);
    defer n1.deinit(a);
    try std.testing.expectEqualStrings("2022-blake3-aes-128-gcm", n1.method.?);
    try std.testing.expectEqualStrings("abc+def/ghi==:jkl==", n1.password.?);

    // 2. Plaintext SIP022 SS2022 where separator ':' is also %3A
    var n2 = try parseLine(a, "ss://2022-blake3-aes-256-gcm%3AkeyA%3D%3D%3AkeyB%3D%3D@1.2.3.4:443#SS2022-2", opts);
    defer n2.deinit(a);
    try std.testing.expectEqualStrings("2022-blake3-aes-256-gcm", n2.method.?);
    try std.testing.expectEqualStrings("keyA==:keyB==", n2.password.?);

    // 3. Base64 userinfo with %3D padding
    const b64_ss2022 = try base64EncodeAlloc(a, "2022-blake3-aes-128-gcm:foo+bar/baz==:qux==");
    defer a.free(b64_ss2022);
    const trimmed_b64 = std.mem.trimRight(u8, b64_ss2022, "=");
    const pad_count = b64_ss2022.len - trimmed_b64.len;
    var pct_uri = std.ArrayList(u8){};
    defer pct_uri.deinit(a);
    try pct_uri.appendSlice(a, "ss://");
    try pct_uri.appendSlice(a, trimmed_b64);
    for (0..pad_count) |_| try pct_uri.appendSlice(a, "%3D");
    try pct_uri.appendSlice(a, "@1.2.3.4:443#SS2022-B64");
    var n3 = try parseLine(a, pct_uri.items, opts);
    defer n3.deinit(a);
    try std.testing.expectEqualStrings("2022-blake3-aes-128-gcm", n3.method.?);
    try std.testing.expectEqualStrings("foo+bar/baz==:qux==", n3.password.?);

    // 4. Base64 userinfo whose decoded password legitimately contains literal %3D must NOT double-decode
    const b64_lit = try base64EncodeAlloc(a, "aes-256-gcm:raw%3Dpass");
    defer a.free(b64_lit);
    const lit_uri = try std.fmt.allocPrint(a, "ss://{s}@1.2.3.4:443#LitPct", .{b64_lit});
    defer a.free(lit_uri);
    var n4 = try parseLine(a, lit_uri, opts);
    defer n4.deinit(a);
    try std.testing.expectEqualStrings("raw%3Dpass", n4.password.?);

    // 5. Trojan URI with percent-encoded special chars + stray literal '%'
    var n5 = try parseLine(a, "trojan://p%3Aa%2Fb%3Dc%40d%zz@t.example.com:443#TrojanPct", opts);
    defer n5.deinit(a);
    try std.testing.expectEqualStrings("p:a/b=c@d%zz", n5.password.?);
}

// ============================================================================
// extract-dns: Clash YAML dns section extraction & private airport DNS filter
// ============================================================================

const well_known_public_dns_hosts = [_][]const u8{
    "223.5.5.5",          "223.6.6.6",
    "119.29.29.29",       "119.28.28.28",
    "114.114.114.114",    "114.114.115.115",
    "180.76.76.76",       "180.184.1.1",
    "180.184.2.2",        "1.2.4.8",
    "210.2.4.8",          "1.1.1.1",
    "1.0.0.1",            "8.8.8.8",
    "8.8.4.4",            "9.9.9.9",
    "149.112.112.112",    "208.67.222.222",
    "208.67.220.220",     "dns.alidns.com",
    "alidns.com",         "doh.pub",
    "dns.pub",            "dot.pub",
    "sm2.doh.pub",        "dns.google",
    "dns.google.com",     "cloudflare-dns.com",
    "one.one.one.one",    "dns.cloudflare.com",
    "dns.quad9.net",      "doh.360.cn",
    "dns.opendns.com",    "dns.adguard.com",
    "dns.adguard-dns.com", "dns.nextdns.io",
};

fn isWellKnownPublicDnsHost(host_lower: []const u8) bool {
    for (well_known_public_dns_hosts) |h| {
        if (std.mem.eql(u8, host_lower, h)) return true;
    }
    return false;
}

fn isBareIpv4WithOptionalPort(text: []const u8) bool {
    var host = text;
    if (std.mem.lastIndexOfScalar(u8, text, ':')) |colon| {
        const port_str = text[colon + 1 ..];
        if (port_str.len == 0) return false;
        for (port_str) |ch| if (!std.ascii.isDigit(ch)) return false;
        host = text[0..colon];
    }
    var parts: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (seg.len == 0 or seg.len > 3) return false;
        for (seg) |ch| if (!std.ascii.isDigit(ch)) return false;
        parts += 1;
    }
    return parts == 4;
}

fn parseValidAirportDnsUrl(raw_in: []const u8, private_only: bool) ?[]const u8 {
    var raw = std.mem.trim(u8, raw_in, " \t\r\n");
    raw = std.mem.trim(u8, raw, "\"'");
    if (raw.len == 0) return null;
    for (raw) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') return null;
    }
    if (std.mem.indexOfScalar(u8, raw, '#')) |hash_idx| {
        raw = raw[0..hash_idx];
    }
    if (raw.len == 0) return null;

    if (std.ascii.eqlIgnoreCase(raw, "system")) return null;
    if (std.ascii.startsWithIgnoreCase(raw, "dhcp://")) return null;
    if (std.ascii.startsWithIgnoreCase(raw, "rcode://")) return null;

    var def_port: u32 = 53;
    var rest: []const u8 = raw;
    if (std.ascii.startsWithIgnoreCase(raw, "https://")) {
        def_port = 443;
        rest = raw[8..];
    } else if (std.ascii.startsWithIgnoreCase(raw, "quic://")) {
        def_port = 853;
        rest = raw[7..];
    } else if (std.ascii.startsWithIgnoreCase(raw, "tls://")) {
        def_port = 853;
        rest = raw[6..];
    } else if (std.ascii.startsWithIgnoreCase(raw, "tcp://")) {
        def_port = 53;
        rest = raw[6..];
    } else if (std.ascii.startsWithIgnoreCase(raw, "udp://")) {
        def_port = 53;
        rest = raw[6..];
    } else if (!isBareIpv4WithOptionalPort(raw)) {
        return null;
    }

    var authority = rest;
    var path: []const u8 = "";
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        authority = rest[0..slash];
        path = rest[slash..];
    }

    var host = authority;
    var port: u32 = def_port;
    if (authority.len > 2 and authority[0] == '[') {
        if (std.mem.indexOf(u8, authority, "]:")) |close_idx| {
            const pstr = authority[close_idx + 2 ..];
            if (std.fmt.parseInt(u32, pstr, 10)) |parsed_port| {
                host = authority[1..close_idx];
                port = parsed_port;
            } else |_| {}
        } else if (authority[authority.len - 1] == ']') {
            host = authority[1 .. authority.len - 1];
        }
    } else if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        if (std.mem.indexOfScalar(u8, authority[colon + 1 ..], ':') == null) {
            const pstr = authority[colon + 1 ..];
            if (std.fmt.parseInt(u32, pstr, 10)) |parsed_port| {
                host = authority[0..colon];
                port = parsed_port;
            } else |_| {}
        }
    }

    var host_buf: [256]u8 = undefined;
    const trimmed_host = std.mem.trimRight(u8, host, ".");
    if (trimmed_host.len == 0 or trimmed_host.len > host_buf.len) return null;
    for (trimmed_host, 0..) |ch, idx| {
        host_buf[idx] = std.ascii.toLower(ch);
    }
    const host_low = host_buf[0..trimmed_host.len];

    if (std.mem.eql(u8, host_low, "127.0.0.1") or std.mem.eql(u8, host_low, "localhost")) return null;

    if (private_only) {
        const is_pub = isWellKnownPublicDnsHost(host_low);
        const has_custom_port = (port != def_port);
        const has_token_path = (path.len > 0 and
            !std.mem.eql(u8, path, "/") and
            !std.mem.eql(u8, path, "/dns-query") and
            !std.mem.eql(u8, path, "/resolve"));
        if (is_pub and !has_custom_port and !has_token_path) return null;
    }

    return raw;
}

fn filterPrivateAirportDnsUrl(raw_in: []const u8) ?[]const u8 {
    return parseValidAirportDnsUrl(raw_in, true);
}

fn isValidPolicyDomainCore(domain: []const u8) bool {
    if (domain.len == 0 or domain.len > 253) return false;
    if (domain[0] == '.' or domain[domain.len - 1] == '.' or domain[0] == '-' or domain[domain.len - 1] == '-') return false;
    if (std.mem.indexOfScalar(u8, domain, '.') == null) return false;
    var prev: u8 = 0;
    for (domain) |ch| {
        if (ch == '.' and prev == '.') return false;
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9') or ch == '.' or ch == '-';
        if (!ok) return false;
        prev = ch;
    }
    return true;
}

fn normalizeDnsPolicyPatternAlloc(allocator: std.mem.Allocator, raw_in: []const u8) !?[]u8 {
    var s = std.mem.trim(u8, raw_in, " \t\r\n");
    s = std.mem.trim(u8, s, "\"'");
    s = std.mem.trim(u8, s, " \t");
    if (s.len == 0) return null;

    var prefix: []const u8 = "";
    var body: []const u8 = s;
    if (std.ascii.startsWithIgnoreCase(s, "full:")) {
        body = s[5..];
    } else if (std.ascii.startsWithIgnoreCase(s, "domain:")) {
        prefix = "+.";
        body = s[7..];
    } else if (std.mem.indexOfScalar(u8, s, ':') != null) {
        // Unsupported Clash matcher (geosite:, rule-set:, regexp:, etc.)
        return null;
    } else if (std.mem.startsWith(u8, s, "+.")) {
        prefix = "+.";
        body = s[2..];
    } else if (std.mem.startsWith(u8, s, "*.")) {
        prefix = "*.";
        body = s[2..];
    } else if (s[0] == '.') {
        prefix = ".";
        body = s[1..];
    }

    body = std.mem.trimRight(u8, body, ".");
    if (body.len == 0 or body.len > 253) return null;
    var lower = try allocator.alloc(u8, body.len);
    defer allocator.free(lower);
    for (body, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
    if (!isValidPolicyDomainCore(lower)) return null;

    return try std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, lower });
}

fn appendDnsPolicyEntries(
    allocator: std.mem.Allocator,
    lines_out: *std.ArrayList([]u8),
    raw_pattern_key: []const u8,
    raw_url: []const u8,
) !void {
    const clean_url = parseValidAirportDnsUrl(raw_url, false) orelse return;
    var key_trim = std.mem.trim(u8, raw_pattern_key, " \t\r\n");
    key_trim = std.mem.trim(u8, key_trim, "\"'");
    var pit = std.mem.splitScalar(u8, key_trim, ',');
    while (pit.next()) |part| {
        const pat = (try normalizeDnsPolicyPatternAlloc(allocator, part)) orelse continue;
        defer allocator.free(pat);
        const line = try std.fmt.allocPrint(allocator, "policy={s}|{s}", .{ pat, clean_url });
        var dup = false;
        for (lines_out.items) |existing| {
            if (std.mem.eql(u8, existing, line)) {
                dup = true;
                break;
            }
        }
        if (dup) {
            allocator.free(line);
        } else {
            try lines_out.append(allocator, line);
        }
    }
}

fn appendDnsPolicyValue(
    allocator: std.mem.Allocator,
    lines_out: *std.ArrayList([]u8),
    raw_pattern_key: []const u8,
    raw_val_in: []const u8,
) !void {
    const raw_val = std.mem.trim(u8, raw_val_in, " \t\r\n");
    if (raw_val.len == 0) return;
    if (raw_val.len >= 2 and raw_val[0] == '[') {
        if (std.mem.lastIndexOfScalar(u8, raw_val, ']')) |close_idx| {
            const inside = raw_val[1..close_idx];
            var sit = std.mem.splitScalar(u8, inside, ',');
            while (sit.next()) |elem| {
                try appendDnsPolicyEntries(allocator, lines_out, raw_pattern_key, elem);
            }
            return;
        }
    }
    try appendDnsPolicyEntries(allocator, lines_out, raw_pattern_key, raw_val);
}

fn parseClashDnsPolicyFlowMap(
    allocator: std.mem.Allocator,
    lines_out: *std.ArrayList([]u8),
    content: []const u8,
) !void {
    var start: usize = 0;
    var in_single = false;
    var in_double = false;
    var escape = false;
    var bracket_depth: usize = 0;
    var idx: usize = 0;
    while (idx <= content.len) : (idx += 1) {
        const at_end = idx == content.len;
        if (!at_end) {
            const ch = content[idx];
            if (escape) {
                escape = false;
                continue;
            }
            if (in_double and ch == '\\') {
                escape = true;
                continue;
            }
            if (!in_double and ch == '\'') {
                in_single = !in_single;
                continue;
            }
            if (!in_single and ch == '"') {
                in_double = !in_double;
                continue;
            }
            if (in_single or in_double) continue;
            if (ch == '[') {
                bracket_depth += 1;
                continue;
            }
            if (ch == ']') {
                if (bracket_depth > 0) bracket_depth -= 1;
                continue;
            }
            if (!(ch == ',' and bracket_depth == 0)) continue;
        }
        const segment = std.mem.trim(u8, content[start..idx], " \t");
        if (segment.len > 0) {
            if (splitYamlKeyValue(segment)) |kv| {
                try appendDnsPolicyValue(allocator, lines_out, kv.key, kv.value);
            }
        }
        start = idx + 1;
    }
}

fn extractClashDnsPolicyLinesAlloc(allocator: std.mem.Allocator, raw: []const u8, policy_key: []const u8) ![][]u8 {
    var items = std.ArrayList([]u8){};
    errdefer {
        for (items.items) |v| allocator.free(v);
        items.deinit(allocator);
    }

    const State = enum { none, dns, policy_map, policy_list };
    var state: State = .none;
    var dns_indent: usize = 0;
    var map_indent: usize = 0;
    var key_indent: usize = 0;
    var cur_key: ?[]u8 = null;
    defer if (cur_key) |k| allocator.free(k);

    const cleaned = trimBom(raw);
    var it = std.mem.splitScalar(u8, cleaned, '\n');
    while (it.next()) |raw_line| {
        const line = std.mem.trimRight(u8, raw_line, "\r");
        const no_comment = trimYamlComment(line);
        const trimmed = std.mem.trim(u8, no_comment, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        var indent: usize = 0;
        while (indent < line.len and line[indent] == ' ') : (indent += 1) {}

        if (state == .none and std.mem.eql(u8, trimmed, "dns:")) {
            state = .dns;
            dns_indent = indent;
            continue;
        }
        if (state != .none and indent <= dns_indent and !std.mem.eql(u8, trimmed, "dns:")) {
            state = .none;
            continue;
        }
        if (state == .none) continue;

        if (state == .policy_list) {
            if (indent < key_indent or (indent == key_indent and trimmed[0] != '-')) {
                state = .policy_map;
            } else if (trimmed[0] == '-') {
                if (cur_key) |ck| {
                    const item = std.mem.trimLeft(u8, trimmed[1..], " \t");
                    try appendDnsPolicyEntries(allocator, &items, ck, item);
                }
                continue;
            } else {
                state = .policy_map;
            }
        }

        if (state == .policy_map) {
            if (indent <= map_indent) {
                state = .dns;
            } else if (splitYamlKeyValue(trimmed)) |kv| {
                const rest = std.mem.trim(u8, kv.value, " \t");
                if (rest.len == 0) {
                    setOwnedOptionalString(allocator, &cur_key, try allocator.dupe(u8, kv.key));
                    key_indent = indent;
                    state = .policy_list;
                } else {
                    try appendDnsPolicyValue(allocator, &items, kv.key, rest);
                }
                continue;
            }
        }

        if (state == .dns) {
            if (trimmed.len > policy_key.len and std.mem.startsWith(u8, trimmed, policy_key) and trimmed[policy_key.len] == ':') {
                const rest = std.mem.trim(u8, trimmed[policy_key.len + 1 ..], " \t");
                if (rest.len >= 2 and rest[0] == '{' and rest[rest.len - 1] == '}') {
                    try parseClashDnsPolicyFlowMap(allocator, &items, rest[1 .. rest.len - 1]);
                    continue;
                }
                if (rest.len == 0) {
                    state = .policy_map;
                    map_indent = indent;
                    continue;
                }
            }
        }
    }

    const SortCtx = struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    };
    std.mem.sort([]u8, items.items, {}, SortCtx.lessThan);
    return try items.toOwnedSlice(allocator);
}

fn extractClashDnsUrlsAlloc(allocator: std.mem.Allocator, raw: []const u8, target_key: []const u8, private_only: bool) ![][]u8 {
    var items = std.ArrayList([]u8){};
    errdefer {
        for (items.items) |v| allocator.free(v);
        items.deinit(allocator);
    }

    const State = enum { none, dns, section };
    var state: State = .none;
    var dns_indent: usize = 0;
    var sec_indent: usize = 0;

    const addItem = struct {
        fn call(alloc: std.mem.Allocator, list: *std.ArrayList([]u8), v_raw: []const u8, priv_only: bool) !void {
            var v = std.mem.trim(u8, v_raw, " \t\r\n");
            v = std.mem.trim(u8, v, "\"'");
            if (v.len == 0) return;
            const out_val = if (priv_only) (filterPrivateAirportDnsUrl(v) orelse return) else v;
            for (list.items) |existing| {
                if (std.mem.eql(u8, existing, out_val)) return;
            }
            try list.append(alloc, try alloc.dupe(u8, out_val));
        }
    }.call;

    const cleaned = trimBom(raw);
    var it = std.mem.splitScalar(u8, cleaned, '\n');
    while (it.next()) |raw_line| {
        const line = std.mem.trimRight(u8, raw_line, "\r");
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        var indent: usize = 0;
        while (indent < line.len and line[indent] == ' ') : (indent += 1) {}

        if (state == .none and std.mem.eql(u8, trimmed, "dns:")) {
            state = .dns;
            dns_indent = indent;
            continue;
        }
        if (state == .dns and indent <= dns_indent and !std.mem.eql(u8, trimmed, "dns:")) {
            state = .none;
        }
        if (state == .section and indent <= dns_indent) {
            state = .none;
        }
        if (state == .none) continue;

        if (state == .section) {
            if (indent < sec_indent or (indent == sec_indent and trimmed[0] != '-')) {
                state = .dns;
            } else if (trimmed[0] == '-') {
                const item = std.mem.trimLeft(u8, trimmed[1..], " \t");
                try addItem(allocator, &items, item, private_only);
                continue;
            }
        }

        if (state == .dns) {
            if (trimmed.len > target_key.len and std.mem.startsWith(u8, trimmed, target_key) and trimmed[target_key.len] == ':') {
                var rest = std.mem.trim(u8, trimmed[target_key.len + 1 ..], " \t");
                if (rest.len >= 2 and rest[0] == '[') {
                    if (std.mem.lastIndexOfScalar(u8, rest, ']')) |close_idx| {
                        const inside = rest[1..close_idx];
                        var sit = std.mem.splitScalar(u8, inside, ',');
                        while (sit.next()) |elem| {
                            try addItem(allocator, &items, elem, private_only);
                        }
                        continue;
                    }
                }
                if (rest.len > 0 and rest[0] == '#') rest = "";
                if (rest.len == 0) {
                    state = .section;
                    sec_indent = indent;
                    continue;
                }
            }
        }
    }

    const SortCtx = struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    };
    std.mem.sort([]u8, items.items, {}, SortCtx.lessThan);
    return try items.toOwnedSlice(allocator);
}

fn runExtractDns(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    const key = options.dns_key orelse "nameserver";
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);

    if (std.mem.eql(u8, key, "proxy-server-nameserver-policy")) {
        const policies = try extractClashDnsPolicyLinesAlloc(allocator, raw, key);
        defer {
            for (policies) |p| allocator.free(p);
            allocator.free(policies);
        }
        for (policies) |p| {
            try out.appendSlice(allocator, p);
            try out.append(allocator, '\n');
        }
    } else {
        const urls = try extractClashDnsUrlsAlloc(allocator, raw, key, options.private_only);
        defer {
            for (urls) |u| allocator.free(u);
            allocator.free(urls);
        }
        for (urls) |u| {
            try out.appendSlice(allocator, u);
            try out.append(allocator, '\n');
        }
        if (std.mem.eql(u8, key, "proxy-server-nameserver")) {
            const policies = try extractClashDnsPolicyLinesAlloc(allocator, raw, "proxy-server-nameserver-policy");
            defer {
                for (policies) |p| allocator.free(p);
                allocator.free(policies);
            }
            for (policies) |p| {
                try out.appendSlice(allocator, p);
                try out.append(allocator, '\n');
            }
        }
    }

    if (options.output) |path| {
        const f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(out.items);
    } else {
        try std.fs.File.stdout().writeAll(out.items);
    }
}

// ============================================================================
// filter-xray-retired: Xray-core retired / insecure config checker on JSONL
// ============================================================================

fn jsonFieldToTextAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap, key: []const u8) ![]u8 {
    const val = obj.get(key) orelse return try allocator.dupe(u8, "");
    return switch (val) {
        .string => |s| try allocator.dupe(u8, s),
        .integer => |n| try std.fmt.allocPrint(allocator, "{d}", .{n}),
        .float => |f| try std.fmt.allocPrint(allocator, "{d}", .{f}),
        .bool => |b| try allocator.dupe(u8, if (b) "true" else "false"),
        .null => try allocator.dupe(u8, ""),
        else => try allocator.dupe(u8, ""),
    };
}

fn isPrivateIpv4Str(ip: []const u8) bool {
    var octets: [4]u16 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, ip, '.');
    while (it.next()) |seg| {
        if (count >= 4 or seg.len == 0 or seg.len > 3) return false;
        for (seg) |ch| if (!std.ascii.isDigit(ch)) return false;
        const v = std.fmt.parseInt(u16, seg, 10) catch return false;
        if (v > 255) return false;
        octets[count] = v;
        count += 1;
    }
    if (count != 4) return false;
    return octets[0] == 127 or
        octets[0] == 10 or
        (octets[0] == 192 and octets[1] == 168) or
        (octets[0] == 169 and octets[1] == 254) or
        (octets[0] == 172 and octets[1] >= 16 and octets[1] <= 31);
}

fn isIpv4LiteralStr(ip: []const u8) bool {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, ip, '.');
    while (it.next()) |seg| {
        if (count >= 4 or seg.len == 0) return false;
        for (seg) |ch| if (!std.ascii.isDigit(ch)) return false;
        count += 1;
    }
    return count == 4;
}

fn isPrivateIpv6Str(h: []const u8) bool {
    if (std.mem.eql(u8, h, "::1")) return true;
    // ^::0*1$
    if (std.mem.startsWith(u8, h, "::") and h.len >= 3 and h[h.len - 1] == '1') {
        var all_zero = true;
        for (h[2 .. h.len - 1]) |ch| {
            if (ch != '0') {
                all_zero = false;
                break;
            }
        }
        if (all_zero) return true;
    }
    // ^(0+:){7}0*1$
    {
        var grp_cnt: usize = 0;
        var ok = true;
        var it = std.mem.splitScalar(u8, h, ':');
        while (it.next()) |seg| {
            if (grp_cnt < 7) {
                if (seg.len == 0) {
                    ok = false;
                    break;
                }
                for (seg) |ch| if (ch != '0') {
                    ok = false;
                    break;
                };
            } else if (grp_cnt == 7) {
                if (seg.len == 0 or seg[seg.len - 1] != '1') {
                    ok = false;
                    break;
                }
                for (seg[0 .. seg.len - 1]) |ch| if (ch != '0') {
                    ok = false;
                    break;
                };
            } else {
                ok = false;
                break;
            }
            grp_cnt += 1;
        }
        if (ok and grp_cnt == 8) return true;
    }
    // ^f[cd][0-9a-f]{2}: or ^fe[89ab][0-9a-f]:
    if (h.len >= 5 and h[4] == ':') {
        const hex2 = std.ascii.isHex(h[2]);
        const hex3 = std.ascii.isHex(h[3]);
        if (h[0] == 'f' and (h[1] == 'c' or h[1] == 'd') and hex2 and hex3) return true;
        if (h[0] == 'f' and h[1] == 'e' and (h[2] == '8' or h[2] == '9' or h[2] == 'a' or h[2] == 'b') and hex3) return true;
    }
    return false;
}

fn isPrivateXrayHost(raw: []const u8) bool {
    var trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
        trimmed = trimmed[1 .. trimmed.len - 1];
    } else if (trimmed.len >= 1 and trimmed[0] == '[') {
        trimmed = trimmed[1..];
    } else if (trimmed.len >= 1 and trimmed[trimmed.len - 1] == ']') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (std.mem.indexOfScalar(u8, trimmed, '%')) |pct| {
        trimmed = trimmed[0..pct];
    }
    trimmed = std.mem.trimRight(u8, trimmed, ".");
    if (trimmed.len == 0) return false;

    var buf: [256]u8 = undefined;
    if (trimmed.len > buf.len) return false;
    for (trimmed, 0..) |ch, idx| buf[idx] = std.ascii.toLower(ch);
    var h: []const u8 = buf[0..trimmed.len];

    if (std.mem.startsWith(u8, h, "::ffff:") and isIpv4LiteralStr(h[7..])) {
        h = h[7..];
    }
    if (isPrivateIpv4Str(h)) return true;
    if (isIpv4LiteralStr(h)) return false;
    if (std.mem.indexOfScalar(u8, h, ':') != null) {
        return isPrivateIpv6Str(h);
    }
    if (std.mem.eql(u8, h, "localhost") or
        std.mem.endsWith(u8, h, ".local") or
        std.mem.endsWith(u8, h, ".lan") or
        std.mem.endsWith(u8, h, ".home.arpa") or
        std.mem.endsWith(u8, h, ".internal") or
        std.mem.endsWith(u8, h, ".localhost"))
    {
        return true;
    }
    if (std.mem.indexOfScalar(u8, h, '.') == null) return true;
    return false;
}

fn containsAllowInsecureTrue(text: []const u8) bool {
    const needle = "\"allowInsecure\"";
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, text, pos, needle)) |idx| {
        var i = idx + needle.len;
        while (i < text.len and (text[i] == ' ' or text[i] == '\t' or text[i] == '\r' or text[i] == '\n')) : (i += 1) {}
        if (i < text.len and text[i] == ':') {
            i += 1;
            while (i < text.len and (text[i] == ' ' or text[i] == '\t' or text[i] == '\r' or text[i] == '\n')) : (i += 1) {}
            if (i + 4 <= text.len and std.mem.eql(u8, text[i .. i + 4], "true")) {
                return true;
            }
        }
        pos = idx + needle.len;
    }
    return false;
}

const RetiredCheckResult = struct {
    hard_reason: ?[]u8 = null,
    warn_reason: ?[]u8 = null,

    fn deinit(self: *RetiredCheckResult, allocator: std.mem.Allocator) void {
        if (self.hard_reason) |v| allocator.free(v);
        if (self.warn_reason) |v| allocator.free(v);
    }
};

fn checkXrayRetiredNodeAlloc(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !RetiredCheckResult {
    const t = try jsonFieldToTextAlloc(allocator, obj, "type");
    defer allocator.free(t);

    const is_v2 = std.mem.eql(u8, t, "3");
    const is_xray = std.mem.eql(u8, t, "4");
    const is_trojan = std.mem.eql(u8, t, "5");
    const is_hy2 = std.mem.eql(u8, t, "8");

    if (is_trojan) {
        const ai = try jsonFieldToTextAlloc(allocator, obj, "trojan_ai");
        defer allocator.free(ai);
        if (std.mem.eql(u8, ai, "1")) {
            return .{ .warn_reason = try allocator.dupe(u8, "开启了已移除的跳过证书验证 (allowInsecure)。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请取消勾选“跳过证书验证 (AllowInsecure)”，升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
        }
        return .{};
    }
    if (is_hy2) {
        const ai = try jsonFieldToTextAlloc(allocator, obj, "hy2_ai");
        defer allocator.free(ai);
        if (std.mem.eql(u8, ai, "1")) {
            return .{ .warn_reason = try allocator.dupe(u8, "开启了已移除的允许不安全 (allowInsecure)。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请取消勾选“允许不安全”，升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
        }
        return .{};
    }
    if (!is_v2 and !is_xray) return .{};

    const uj_key = if (is_xray) "xray_use_json" else "v2ray_use_json";
    const json_key = if (is_xray) "xray_json" else "v2ray_json";
    const net_key = if (is_xray) "xray_network" else "v2ray_network";
    const sec_key = if (is_xray) "xray_network_security" else "v2ray_network_security";
    const ai_key = if (is_xray) "xray_network_security_ai" else "v2ray_network_security_ai";
    const kcph_key = if (is_xray) "xray_headtype_kcp" else "v2ray_headtype_kcp";
    const kcps_key = if (is_xray) "xray_kcp_seed" else "v2ray_kcp_seed";

    const uj = try jsonFieldToTextAlloc(allocator, obj, uj_key);
    defer allocator.free(uj);

    if (std.mem.eql(u8, uj, "1")) {
        const jraw = try jsonFieldToTextAlloc(allocator, obj, json_key);
        defer allocator.free(jraw);
        if (jraw.len > 0) {
            if (containsAllowInsecureTrue(jraw)) {
                return .{ .hard_reason = try allocator.dupe(u8, "自定义 JSON 中包含 allowInsecure: true。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
            }
            if (try maybeDecodeBase64Text(allocator, jraw)) |jdec| {
                defer allocator.free(jdec);
                if (containsAllowInsecureTrue(jdec)) {
                    return .{ .hard_reason = try allocator.dupe(u8, "自定义 JSON 中包含 allowInsecure: true。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
                }
            }
        }
        return .{};
    }

    const net_raw = try jsonFieldToTextAlloc(allocator, obj, net_key);
    defer allocator.free(net_raw);
    const net = try std.ascii.allocLowerString(allocator, net_raw);
    defer allocator.free(net);

    const sec_raw = try jsonFieldToTextAlloc(allocator, obj, sec_key);
    defer allocator.free(sec_raw);
    const sec = try std.ascii.allocLowerString(allocator, sec_raw);
    defer allocator.free(sec);

    const kcph_raw = try jsonFieldToTextAlloc(allocator, obj, kcph_key);
    defer allocator.free(kcph_raw);
    const kcph = try std.ascii.allocLowerString(allocator, kcph_raw);
    defer allocator.free(kcph);

    const kcps = try jsonFieldToTextAlloc(allocator, obj, kcps_key);
    defer allocator.free(kcps);

    if (std.mem.eql(u8, net, "h2") or std.mem.eql(u8, net, "h3") or std.mem.eql(u8, net, "http") or std.mem.eql(u8, net, "quic")) {
        return .{ .hard_reason = try std.fmt.allocPrint(allocator, "使用了已移除的 {s} 传输协议（Xray-core 新版已移除该传输，并非 fancyss 插件故障；请升级服务端配置改用 XHTTP / WS / gRPC）", .{net}) };
    }
    if (std.mem.eql(u8, net, "kcp") and (kcps.len > 0 or (kcph.len > 0 and !std.mem.eql(u8, kcph, "none")))) {
        return .{ .hard_reason = try allocator.dupe(u8, "使用了已弃用的 mKCP seed/header 伪装参数（Xray-core 新版已忽略旧参数，并非 fancyss 插件故障；需与服务端对齐 FinalMask）") };
    }

    if (is_xray) {
        if (std.mem.eql(u8, sec, "xtls")) {
            return .{ .hard_reason = try allocator.dupe(u8, "使用了已移除的旧版 XTLS 安全层（Xray-core 新版已移除旧 XTLS，并非 fancyss 插件故障；请升级服务端改用 TLS/REALITY + Vision）") };
        }
        const flow = try jsonFieldToTextAlloc(allocator, obj, "xray_flow");
        defer allocator.free(flow);
        if (flow.len > 0 and !std.mem.eql(u8, flow, "xtls-rprx-vision") and !std.mem.eql(u8, flow, "xtls-rprx-vision-udp443")) {
            return .{ .hard_reason = try std.fmt.allocPrint(allocator, "使用了已移除的旧版 VLESS 流控 {s}（Xray-core 新版仅保留 Vision 流控，并非 fancyss 插件故障）", .{flow}) };
        }

        const xp_raw = try jsonFieldToTextAlloc(allocator, obj, "xray_prot");
        defer allocator.free(xp_raw);
        const xp = try std.ascii.allocLowerString(allocator, xp_raw);
        defer allocator.free(xp);

        const enc_raw = try jsonFieldToTextAlloc(allocator, obj, "xray_encryption");
        defer allocator.free(enc_raw);
        const enc = try std.ascii.allocLowerString(allocator, enc_raw);
        defer allocator.free(enc);

        const server = try jsonFieldToTextAlloc(allocator, obj, "server");
        defer allocator.free(server);

        if (!std.mem.eql(u8, net, "xdrive") and
            !std.mem.eql(u8, xp, "socks") and !std.mem.eql(u8, xp, "socks5") and !std.mem.eql(u8, xp, "wireguard") and !std.mem.eql(u8, xp, "vmess") and
            (sec.len == 0 or std.mem.eql(u8, sec, "none")) and
            (enc.len == 0 or std.mem.eql(u8, enc, "none")) and
            !isPrivateXrayHost(server))
        {
            return .{ .hard_reason = try allocator.dupe(u8, "公网明文 VLESS 未开启 TLS/REALITY 且未配置 VLESS 加密（Xray-core 新版仅允许内网/本地地址使用明文 VLESS，公网地址禁止无加密传输；此为 Xray-core 上游安全策略，并非 fancyss 插件故障，请开启 TLS/REALITY 或升级服务端配置）") };
        }

        if (std.mem.eql(u8, sec, "tls") and !std.mem.eql(u8, net, "xdrive") and
            !std.mem.eql(u8, xp, "socks") and !std.mem.eql(u8, xp, "socks5") and !std.mem.eql(u8, xp, "wireguard"))
        {
            const ai = try jsonFieldToTextAlloc(allocator, obj, ai_key);
            defer allocator.free(ai);
            if (std.mem.eql(u8, ai, "1")) {
                return .{ .warn_reason = try allocator.dupe(u8, "开启了已移除的跳过证书验证 (allowInsecure)。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请取消勾选“跳过证书验证 (AllowInsecure)”，升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
            }
        }
        if (std.mem.eql(u8, net, "xhttp")) {
            const xextra = try jsonFieldToTextAlloc(allocator, obj, "xray_xhttp_extra");
            defer allocator.free(xextra);
            if (xextra.len > 0 and containsAllowInsecureTrue(xextra)) {
                return .{ .warn_reason = try allocator.dupe(u8, "xhttp extra / downloadSettings 中开启了已移除的跳过证书验证 (allowInsecure)。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请在订阅中开启「强制安全」或移除 downloadSettings.tlsSettings.allowInsecure") };
            }
        }
    } else if (is_v2 and std.mem.eql(u8, sec, "tls")) {
        const ai = try jsonFieldToTextAlloc(allocator, obj, ai_key);
        defer allocator.free(ai);
        if (std.mem.eql(u8, ai, "1")) {
            return .{ .warn_reason = try allocator.dupe(u8, "开启了已移除的跳过证书验证 (allowInsecure)。Xray-core 新版本已于 2026-06-01 彻底移除该不安全参数（此为 Xray-core 上游安全策略，并非 fancyss 插件故障）；请取消勾选“跳过证书验证 (AllowInsecure)”，升级服务端使用正规证书，或改用 pinnedPeerCertSha256 / verifyPeerCertByName") };
        }
    }

    return .{};
}

fn sanitizeTsvNameAlloc(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out = try allocator.alloc(u8, raw.len);
    for (raw, 0..) |ch, idx| {
        out[idx] = if (ch == '\r' or ch == '\n' or ch == '\t') ' ' else ch;
    }
    return out;
}

fn runFilterXrayRetired(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var kept_buf = std.ArrayList(u8){};
    defer kept_buf.deinit(allocator);
    var skip_buf = std.ArrayList(u8){};
    defer skip_buf.deinit(allocator);
    var warn_buf = std.ArrayList(u8){};
    defer warn_buf.deinit(allocator);

    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch {
            try kept_buf.appendSlice(allocator, line);
            try kept_buf.append(allocator, '\n');
            continue;
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            try kept_buf.appendSlice(allocator, line);
            try kept_buf.append(allocator, '\n');
            continue;
        }

        const obj = parsed.value.object;
        var res = try checkXrayRetiredNodeAlloc(allocator, obj);
        defer res.deinit(allocator);

        const nm_raw = blk: {
            const n1 = try jsonFieldToTextAlloc(allocator, obj, "name");
            if (n1.len > 0) break :blk n1;
            allocator.free(n1);
            const n2 = try jsonFieldToTextAlloc(allocator, obj, "_id");
            if (n2.len > 0) break :blk n2;
            allocator.free(n2);
            break :blk try allocator.dupe(u8, "未命名节点");
        };
        defer allocator.free(nm_raw);
        const nm = try sanitizeTsvNameAlloc(allocator, nm_raw);
        defer allocator.free(nm);

        if (res.hard_reason) |hr| {
            try skip_buf.appendSlice(allocator, nm);
            try skip_buf.append(allocator, '\t');
            try skip_buf.appendSlice(allocator, hr);
            try skip_buf.append(allocator, '\n');
        } else {
            if (res.warn_reason) |wr| {
                try warn_buf.appendSlice(allocator, nm);
                try warn_buf.append(allocator, '\t');
                try warn_buf.appendSlice(allocator, wr);
                try warn_buf.append(allocator, '\n');
            }
            try kept_buf.appendSlice(allocator, line);
            try kept_buf.append(allocator, '\n');
        }
    }

    if (options.output) |path| {
        const f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(kept_buf.items);
    } else {
        try std.fs.File.stdout().writeAll(kept_buf.items);
    }
    if (options.skip_output) |path| {
        const f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(skip_buf.items);
    }
    if (options.warn_output) |path| {
        const f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(warn_buf.items);
    }
}

test "extract-dns parses nameserver and private proxy-server-nameserver" {
    const a = std.testing.allocator;
    const yaml =
        \\port: 7890
        \\dns:
        \\  enable: true
        \\  nameserver:
        \\    - https://dns.alidns.com/dns-query
        \\    - 223.5.5.5
        \\  proxy-server-nameserver:
        \\    - 223.5.5.5
        \\    - 119.29.29.29#DIRECT
        \\    - system
        \\    - dhcp://eth0
        \\    - 127.0.0.1:5353
        \\    - https://dns.alidns.com/dns-query
        \\    - https://dns.alidns.com:8443/dns-query
        \\    - https://dns.alidns.com/custom-token
        \\    - https://priv.airport-dns.net/dns-query#DIRECT
        \\    - 10.10.0.53:5353
        \\proxies:
        \\  - {name: A, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: p}
    ;

    const ns = try extractClashDnsUrlsAlloc(a, yaml, "nameserver", false);
    defer {
        for (ns) |u| a.free(u);
        a.free(ns);
    }
    try std.testing.expectEqual(@as(usize, 2), ns.len);
    try std.testing.expectEqualStrings("223.5.5.5", ns[0]);
    try std.testing.expectEqualStrings("https://dns.alidns.com/dns-query", ns[1]);

    const pns = try extractClashDnsUrlsAlloc(a, yaml, "proxy-server-nameserver", true);
    defer {
        for (pns) |u| a.free(u);
        a.free(pns);
    }
    try std.testing.expectEqual(@as(usize, 4), pns.len);
    try std.testing.expectEqualStrings("10.10.0.53:5353", pns[0]);
    try std.testing.expectEqualStrings("https://dns.alidns.com/custom-token", pns[1]);
    try std.testing.expectEqualStrings("https://dns.alidns.com:8443/dns-query", pns[2]);
    try std.testing.expectEqualStrings("https://priv.airport-dns.net/dns-query", pns[3]);

    // Inline flow list syntax
    const yaml_inline = "dns:\n  proxy-server-nameserver: [8.8.8.8, 'tls://custom.ns.example:853', \"10.2.3.4\"]\n";
    const pns2 = try extractClashDnsUrlsAlloc(a, yaml_inline, "proxy-server-nameserver", true);
    defer {
        for (pns2) |u| a.free(u);
        a.free(pns2);
    }
    try std.testing.expectEqual(@as(usize, 2), pns2.len);
    try std.testing.expectEqualStrings("10.2.3.4", pns2[0]);
    try std.testing.expectEqualStrings("tls://custom.ns.example:853", pns2[1]);
}

test "filter-xray-retired matches retired, private vless, and allowInsecure rules" {
    const a = std.testing.allocator;

    // 1. Public plaintext VLESS -> hard retired
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"4\",\"xray_prot\":\"vless\",\"server\":\"1.2.3.4\",\"xray_network\":\"tcp\",\"xray_network_security\":\"none\",\"xray_encryption\":\"none\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason != null);
    }
    // 2. Private/LAN plaintext VLESS -> allowed
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"4\",\"xray_prot\":\"vless\",\"server\":\"192.168.1.10\",\"xray_network\":\"tcp\",\"xray_network_security\":\"none\",\"xray_encryption\":\"none\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason == null and r.warn_reason == null);
    }
    // 3. Trojan allowInsecure=1 -> warn (keep)
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"5\",\"trojan_ai\":\"1\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason == null and r.warn_reason != null);
    }
    // 4. Hy2 allowInsecure=1 -> warn (keep)
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"8\",\"hy2_ai\":\"1\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason == null and r.warn_reason != null);
    }
    // 5. Retired h2 transport -> hard retired
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"4\",\"xray_prot\":\"vless\",\"server\":\"1.2.3.4\",\"xray_network\":\"h2\",\"xray_network_security\":\"tls\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason != null);
    }
    // 6. Custom JSON with allowInsecure: true (raw & base64) -> hard retired
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"4\",\"xray_use_json\":\"1\",\"xray_json\":\"{\\\"allowInsecure\\\": true}\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason != null);
    }
    // 7. VLESS with TLS + allowInsecure=1 -> warn (keep)
    {
        var p = try std.json.parseFromSlice(std.json.Value, a, "{\"type\":\"4\",\"xray_prot\":\"vless\",\"server\":\"1.2.3.4\",\"xray_network\":\"ws\",\"xray_network_security\":\"tls\",\"xray_network_security_ai\":\"1\"}", .{});
        defer p.deinit();
        var r = try checkXrayRetiredNodeAlloc(a, p.value.object);
        defer r.deinit(a);
        try std.testing.expect(r.hard_reason == null and r.warn_reason != null);
    }
}

fn fancyssTypePrefix(type_id: []const u8, xray_prot: []const u8) []const u8 {
    if (std.mem.eql(u8, type_id, "0")) return "🟢SS节点：";
    if (std.mem.eql(u8, type_id, "1")) return "🔵SSR节点：";
    if (std.mem.eql(u8, type_id, "3")) return "🟠vmess节点：";
    if (std.mem.eql(u8, type_id, "4")) {
        if (std.mem.eql(u8, xray_prot, "vmess")) return "🟠vmess节点：";
        if (std.mem.eql(u8, xray_prot, "vless")) return "🟣vless节点：";
        if (std.mem.eql(u8, xray_prot, "socks")) return "🔹SOCKS5节点：";
        if (std.mem.eql(u8, xray_prot, "wireguard")) return "🔸WireGuard节点：";
        return "🟣xray节点：";
    }
    if (std.mem.eql(u8, type_id, "5")) return "🟡trojan节点：";
    if (std.mem.eql(u8, type_id, "6")) return "🟧Naïve节点：";
    if (std.mem.eql(u8, type_id, "7")) return "🟫tuic节点：";
    if (std.mem.eql(u8, type_id, "8")) return "🟤hysteria2节点：";
    if (std.mem.eql(u8, type_id, "9")) return "🟨AnyTLS节点：";
    if (std.mem.eql(u8, type_id, "11")) return "🔷Mieru节点：";
    return "⚪节点：";
}

fn emitCompareLogLine(writer: anytype, reason: []const u8, old_node: ?CompareNode, new_node: ?CompareNode) !void {
    const type_id = if (new_node) |n| n.type_id else if (old_node) |n| n.type_id else "";
    const xray_prot = if (new_node) |n| n.xray_prot else if (old_node) |n| n.xray_prot else "";
    const old_name = if (old_node) |n| n.name else "";
    const new_name = if (new_node) |n| n.name else "";
    const prefix = fancyssTypePrefix(type_id, xray_prot);
    if (std.mem.eql(u8, reason, "param")) {
        const display = if (new_name.len > 0) new_name else old_name;
        try writer.print("{s}{s}，发现节点参数改变。\n", .{ prefix, display });
    } else if (std.mem.eql(u8, reason, "rename")) {
        try writer.print("{s}{s}，发现节点名改变：{s} -> {s}\n", .{ prefix, new_name, old_name, new_name });
    } else if (std.mem.eql(u8, reason, "deleted")) {
        try writer.print("{s}{s}，检测到节点已删除。\n", .{ prefix, old_name });
    } else if (std.mem.eql(u8, reason, "new")) {
        try writer.print("{s}{s}，检测到新增节点。\n", .{ prefix, new_name });
    }
}

fn writeCompareDiffWithFormat(writer: anytype, allocator: std.mem.Allocator, old_nodes: []const CompareNode, new_nodes: []const CompareNode, diff_format: DiffFormat) !DiffSummary {
    if (diff_format == .tsv) {
        return try writeCompareDiff(writer, allocator, old_nodes, new_nodes);
    }
    const old_used = try allocator.alloc(bool, old_nodes.len);
    defer allocator.free(old_used);
    @memset(old_used, false);
    const new_used = try allocator.alloc(bool, new_nodes.len);
    defer allocator.free(new_used);
    @memset(new_used, false);
    var summary = DiffSummary{};

    for (old_nodes, 0..) |old_node, old_idx| {
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .identity, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
    }
    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .primary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .primary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        try emitCompareLogLine(writer, "param", old_node, new_nodes[new_idx]);
        summary.param += 1;
    }
    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .profile_name, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .profile_name, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        try emitCompareLogLine(writer, "param", old_node, new_nodes[new_idx]);
        summary.param += 1;
    }
    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .profile_secondary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .profile_secondary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        if (!std.mem.eql(u8, old_node.name, new_nodes[new_idx].name)) {
            try emitCompareLogLine(writer, "rename", old_node, new_nodes[new_idx]);
            summary.rename += 1;
        }
    }
    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        if (countUnmatchedIdentity(new_nodes, new_used, .scope_secondary, old_node) != 1) continue;
        const new_idx = findUnmatchedIdentity(new_nodes, new_used, .scope_secondary, old_node) orelse continue;
        old_used[old_idx] = true;
        new_used[new_idx] = true;
        if (!std.mem.eql(u8, old_node.name, new_nodes[new_idx].name)) {
            try emitCompareLogLine(writer, "rename", old_node, new_nodes[new_idx]);
            summary.rename += 1;
        }
    }
    for (old_nodes, 0..) |old_node, old_idx| {
        if (old_used[old_idx]) continue;
        try emitCompareLogLine(writer, "deleted", old_node, null);
        summary.deleted += 1;
    }
    for (new_nodes, 0..) |new_node, new_idx| {
        if (new_used[new_idx]) continue;
        try emitCompareLogLine(writer, "new", null, new_node);
        summary.new += 1;
    }
    if (summary.param + summary.rename + summary.new + summary.deleted > 0) {
        try writer.print("ℹ️节点变更分类：参数改变{d}个，名称改变{d}个，新增{d}个，删除{d}个。\n", .{
            summary.param,
            summary.rename,
            summary.new,
            summary.deleted,
        });
    }
    return summary;
}

fn isKnownOrIgnoredSchemeLower(scheme_lc: []const u8) bool {
    const known = [_][]const u8{
        "ss", "ssr", "vmess", "vless", "trojan", "hysteria2", "hy2",
        "tuic", "naive+https", "naive+quic", "anytls", "socks5", "socks",
        "mieru", "mierus", "wireguard", "wg",
        "http", "https",
    };
    for (known) |k| {
        if (std.mem.eql(u8, scheme_lc, k)) return true;
    }
    return false;
}

fn isValidSchemeName(s: []const u8) bool {
    if (s.len == 0 or !std.ascii.isAlphabetic(s[0])) return false;
    for (s[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '.' and c != '-') return false;
    }
    return true;
}

fn writeFancyssNodeLogFile(path: []const u8, rendered_nodes: []const CompareNode) !void {
    var file = try std.fs.cwd().createFile(path, .{ .truncate = true });
    defer file.close();
    const w = file.deprecatedWriter();
    for (rendered_nodes) |node| {
        if (node.name.len == 0) continue;
        const prefix = fancyssTypePrefix(node.type_id, node.xray_prot);
        try w.print("{s}{s}\n", .{ prefix, node.name });
    }
}

fn writeFancyssShellSummaryFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    raw_input: []const u8,
    result: ParseResult,
    rendered_nodes: []const CompareNode,
    pkg_type: []const u8,
) !void {
    var raw_counts = std.StringHashMap(usize).init(allocator);
    defer raw_counts.deinit();
    for (result.nodes.items) |node| {
        try incrementCount(&raw_counts, schemeSummaryKey(node));
    }
    var kept_counts = std.StringHashMap(usize).init(allocator);
    defer kept_counts.deinit();
    for (rendered_nodes) |node| {
        try incrementCount(&kept_counts, renderSummaryKey(node));
    }

    const r_ss = raw_counts.get("ss") orelse 0;
    const r_ssr = raw_counts.get("ssr") orelse 0;
    const r_vm = raw_counts.get("vmess") orelse 0;
    const r_vl = raw_counts.get("vless") orelse 0;
    const r_tj = raw_counts.get("trojan") orelse 0;
    const r_h2 = raw_counts.get("hysteria2") orelse 0;
    const r_tc = raw_counts.get("tuic") orelse 0;
    const r_nv = raw_counts.get("naive") orelse 0;
    const r_at = raw_counts.get("anytls") orelse 0;
    const r_sk = raw_counts.get("socks5") orelse 0;
    const r_mr = raw_counts.get("mieru") orelse 0;
    const r_wg = raw_counts.get("wireguard") orelse 0;
    var r_tot = r_ss + r_ssr + r_vm + r_vl + r_tj + r_h2 + r_at + r_sk + r_mr + r_wg;
    if (std.mem.eql(u8, pkg_type, "full")) {
        r_tot += r_tc + r_nv;
    }
    const raw_uri = if (result.uri_lines > 0) result.uri_lines else result.total_lines;
    const filtered_nodes = if (result.nodes.items.len >= rendered_nodes.len)
        result.nodes.items.len - rendered_nodes.len
    else
        0;

    var file = try std.fs.cwd().createFile(path, .{ .truncate = true });
    defer file.close();
    const w = file.deprecatedWriter();
    try w.print("{d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d}\n", .{
        raw_uri, r_ss, r_ssr, r_vm, r_vl, r_tj, r_h2, r_tc, r_nv, r_at, r_sk, r_mr, r_wg, r_tot,
    });
    try w.print("{d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d}\n", .{
        result.uri_lines,
        rendered_nodes.len,
        filtered_nodes,
        result.nodes.items.len,
        kept_counts.get("ss") orelse 0,
        kept_counts.get("ssr") orelse 0,
        kept_counts.get("vmess") orelse 0,
        kept_counts.get("vless") orelse 0,
        kept_counts.get("trojan") orelse 0,
        kept_counts.get("naive") orelse 0,
        kept_counts.get("tuic") orelse 0,
        kept_counts.get("hysteria2") orelse 0,
        kept_counts.get("anytls") orelse 0,
        kept_counts.get("socks5") orelse 0,
        kept_counts.get("mieru") orelse 0,
        kept_counts.get("wireguard") orelse 0,
    });

    // Lines 3+: unsupported URI scheme counts (matching sub_log_unsupported_scheme_summary)
    if (result.kind != .clash_yaml and result.kind != .json) {
        const info = detectContentInfo(allocator, raw_input) catch null;
        defer if (info) |ci| {
            if (ci.content.ptr != raw_input.ptr) allocator.free(ci.content);
        };
        const scan_text = if (info) |ci| ci.content else raw_input;
        var unsup = std.StringHashMap(usize).init(allocator);
        defer {
            var it = unsup.keyIterator();
            while (it.next()) |k| allocator.free(k.*);
            unsup.deinit();
        }
        var lines_it = std.mem.tokenizeAny(u8, scan_text, "\r\n");
        while (lines_it.next()) |raw_line| {
            const sep_idx = std.mem.indexOf(u8, raw_line, "://") orelse continue;
            const scheme = std.mem.trim(u8, raw_line[0..sep_idx], " \t\r");
            if (!isValidSchemeName(scheme)) continue;
            var lc_buf: [64]u8 = undefined;
            if (scheme.len > lc_buf.len) continue;
            for (scheme, 0..) |ch, idx| lc_buf[idx] = std.ascii.toLower(ch);
            if (isKnownOrIgnoredSchemeLower(lc_buf[0..scheme.len])) continue;
            if (unsup.getPtr(scheme)) |ptr| {
                ptr.* += 1;
            } else {
                const owned = try allocator.dupe(u8, scheme);
                try unsup.put(owned, 1);
            }
        }
        if (unsup.count() > 0) {
            var keys = std.ArrayList([]const u8){};
            defer keys.deinit(allocator);
            var kit = unsup.keyIterator();
            while (kit.next()) |k| try keys.append(allocator, k.*);
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lessThan);
            for (keys.items) |k| {
                try w.print("⚫{s}节点：{d}个（不支持）\n", .{ k, unsup.get(k).? });
            }
        }
        // When zero valid nodes could be extracted, surface sanitized per-line parse reasons
        // so offline/manual import logs explain exactly why a supported-scheme URI failed.
        if (result.nodes.items.len == 0 and result.invalid_notices.items.len > 0) {
            for (result.invalid_notices.items) |notice| {
                const sc = notice.schemeSlice();
                if (sc.len > 0) {
                    try w.print("⚠️第 {d} 行 {s} 链接解析失败：{s}\n", .{ notice.line, sc, notice.reason });
                } else {
                    try w.print("⚠️第 {d} 行链接解析失败：{s}\n", .{ notice.line, notice.reason });
                }
            }
            if (result.invalid_lines > result.invalid_notices.items.len) {
                try w.print("⚠️其余 {d} 行无效链接已折叠省略。\n", .{result.invalid_lines - result.invalid_notices.items.len});
            }
        }
    }
}

fn runFilterNodes(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var exclude_filter = try KeywordFilter.init(allocator, options.exclude_pattern);
    defer exclude_filter.deinit(allocator);
    var include_filter = try KeywordFilter.init(allocator, options.include_pattern);
    defer include_filter.deinit(allocator);

    var out_buf = std.ArrayList(u8){};
    defer out_buf.deinit(allocator);
    const out_w = out_buf.writer(allocator);

    var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t");
        if (line.len == 0) continue;
        var parsed_node = parseCompareNodeAlloc(allocator, line, false) catch {
            try out_w.writeAll(line);
            try out_w.writeAll("\n");
            continue;
        };
        defer parsed_node.deinit(allocator);
        if (try shouldKeepRenderedNode(allocator, parsed_node, &exclude_filter, &include_filter, options.keep_info_node)) {
            try out_w.writeAll(line);
            try out_w.writeAll("\n");
        }
    }

    if (options.output) |path| {
        var f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(out_buf.items);
    } else {
        try std.fs.File.stdout().writeAll(out_buf.items);
    }
}

fn isVolatileHashKey(k: []const u8) bool {
    const volatile_keys = [_][]const u8{
        "_id", "_schema", "_rev", "_source", "_updated_at", "_created_at",
        "_migrated_from", "_b64_mode", "_identity", "_identity_primary",
        "_identity_secondary", "_identity_ver", "server_ip", "latency", "ping",
    };
    for (volatile_keys) |vk| {
        if (std.mem.eql(u8, k, vk)) return true;
    }
    return false;
}

fn isLegacyB64Field(k: []const u8) bool {
    return std.mem.eql(u8, k, "password") or
        std.mem.eql(u8, k, "naive_pass") or
        std.mem.eql(u8, k, "v2ray_json") or
        std.mem.eql(u8, k, "xray_json") or
        std.mem.eql(u8, k, "tuic_json");
}

fn isJsonConfigField(k: []const u8) bool {
    return std.mem.eql(u8, k, "v2ray_json") or
        std.mem.eql(u8, k, "xray_json") or
        std.mem.eql(u8, k, "tuic_json");
}

fn tryDecodeBase64SmartAlloc(allocator: std.mem.Allocator, raw: []const u8) ?[]u8 {
    if (raw.len == 0) return null;
    var norm = std.ArrayList(u8){};
    defer norm.deinit(allocator);
    for (raw) |ch| {
        switch (ch) {
            ' ', '\t', '\r', '\n' => continue,
            '-' => norm.append(allocator, '+') catch return null,
            '_' => norm.append(allocator, '/') catch return null,
            'A'...'Z', 'a'...'z', '0'...'9', '+', '/', '=' => norm.append(allocator, ch) catch return null,
            else => return null,
        }
    }
    if (norm.items.len == 0 or norm.items.len % 4 == 1) return null;
    while (norm.items.len % 4 != 0) {
        norm.append(allocator, '=') catch return null;
    }
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(norm.items) catch return null;
    const buf = allocator.alloc(u8, dec_len) catch return null;
    std.base64.standard.Decoder.decode(buf, norm.items) catch {
        allocator.free(buf);
        return null;
    };
    return buf;
}

fn ensureHashDefaultField(arena: std.mem.Allocator, obj: *std.json.ObjectMap, key: []const u8, default_val: []const u8) !void {
    if (obj.get(key)) |v| {
        switch (v) {
            .string => |s| if (s.len > 0) return,
            .null => {},
            else => return,
        }
    }
    const k_dup = try arena.dupe(u8, key);
    const v_dup = try arena.dupe(u8, default_val);
    try obj.put(k_dup, .{ .string = v_dup });
}

fn applyNodeDefaultFieldsForHash(arena: std.mem.Allocator, obj: *std.json.ObjectMap) !void {
    const node_type = if (obj.get("type")) |v| (if (v == .string) v.string else "") else "";
    const ss_obfs = if (obj.get("ss_obfs")) |v| (if (v == .string) v.string else "") else "";
    const default_mode: []const u8 = if (std.mem.eql(u8, node_type, "6") or (std.mem.eql(u8, node_type, "0") and std.mem.eql(u8, ss_obfs, "tls"))) "2" else "7";
    try ensureHashDefaultField(arena, obj, "mode", default_mode);
    if (std.mem.eql(u8, node_type, "0")) {
        try ensureHashDefaultField(arena, obj, "ss_obfs", "0");
    } else if (std.mem.eql(u8, node_type, "1")) {
        try ensureHashDefaultField(arena, obj, "rss_protocol", "origin");
        try ensureHashDefaultField(arena, obj, "rss_obfs", "plain");
    } else if (std.mem.eql(u8, node_type, "3")) {
        try ensureHashDefaultField(arena, obj, "v2ray_alterid", "0");
        try ensureHashDefaultField(arena, obj, "v2ray_security", "auto");
        try ensureHashDefaultField(arena, obj, "v2ray_network", "tcp");
        try ensureHashDefaultField(arena, obj, "v2ray_headtype_tcp", "none");
        try ensureHashDefaultField(arena, obj, "v2ray_headtype_kcp", "none");
        try ensureHashDefaultField(arena, obj, "v2ray_headtype_quic", "none");
        try ensureHashDefaultField(arena, obj, "v2ray_grpc_mode", "multi");
        try ensureHashDefaultField(arena, obj, "v2ray_network_security", "none");
    } else if (std.mem.eql(u8, node_type, "4")) {
        try ensureHashDefaultField(arena, obj, "xray_alterid", "0");
        try ensureHashDefaultField(arena, obj, "xray_encryption", "none");
        try ensureHashDefaultField(arena, obj, "xray_network", "tcp");
        try ensureHashDefaultField(arena, obj, "xray_headtype_tcp", "none");
        try ensureHashDefaultField(arena, obj, "xray_headtype_kcp", "none");
        try ensureHashDefaultField(arena, obj, "xray_headtype_quic", "none");
        try ensureHashDefaultField(arena, obj, "xray_grpc_mode", "gun");
        try ensureHashDefaultField(arena, obj, "xray_xhttp_mode", "auto");
        try ensureHashDefaultField(arena, obj, "xray_network_security", "none");
    } else if (std.mem.eql(u8, node_type, "6")) {
        try ensureHashDefaultField(arena, obj, "naive_prot", "https");
    } else if (std.mem.eql(u8, node_type, "8")) {
        try ensureHashDefaultField(arena, obj, "hy2_obfs", "0");
    } else if (std.mem.eql(u8, node_type, "9")) {
        try ensureHashDefaultField(arena, obj, "anytls_ai", "0");
    }
}

fn writeSortedJsonValue(writer: anytype, allocator: std.mem.Allocator, value: std.json.Value) !void {
    switch (value) {
        .null => try writer.writeAll("null"),
        .bool => |b| try writer.writeAll(if (b) "true" else "false"),
        .integer => |n| try writer.print("{d}", .{n}),
        .float => |f| try writer.print("{d}", .{f}),
        .number_string => |s| try writer.writeAll(s),
        .string => |s| try writeJsonString(writer, s),
        .array => |arr| {
            try writer.writeAll("[");
            for (arr.items, 0..) |item, idx| {
                if (idx > 0) try writer.writeAll(",");
                try writeSortedJsonValue(writer, allocator, item);
            }
            try writer.writeAll("]");
        },
        .object => |obj| {
            var keys = std.ArrayList([]const u8){};
            defer keys.deinit(allocator);
            var it = obj.iterator();
            while (it.next()) |e| {
                try keys.append(allocator, e.key_ptr.*);
            }
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lessThan);
            try writer.writeAll("{");
            for (keys.items, 0..) |k, idx| {
                if (idx > 0) try writer.writeAll(",");
                try writeJsonString(writer, k);
                try writer.writeAll(":");
                try writeSortedJsonValue(writer, allocator, obj.get(k).?);
            }
            try writer.writeAll("}");
        },
    }
}

fn normalizeJsonConfigStringAlloc(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{}) catch {
        return try allocator.dupe(u8, text);
    };
    defer parsed.deinit();
    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    try writeSortedJsonValue(out.writer(allocator), allocator, parsed.value);
    return try out.toOwnedSlice(allocator);
}

fn canonicalizeNodeLineForHashAlloc(allocator: std.mem.Allocator, raw_line: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw_line, .{}) catch {
        return try allocator.dupe(u8, raw_line);
    };
    defer parsed.deinit();
    if (parsed.value != .object) return try allocator.dupe(u8, raw_line);
    var obj = &parsed.value.object;
    try applyNodeDefaultFieldsForHash(parsed.arena.allocator(), obj);

    const b64_mode = if (obj.get("_b64_mode")) |v| (if (v == .string) v.string else "") else "";
    const source = if (obj.get("_source")) |v| (if (v == .string) v.string else "") else "";
    const legacy_b64 = !std.mem.eql(u8, b64_mode, "raw") and (source.len == 0 or std.mem.eql(u8, source, "subscribe"));

    var keys = std.ArrayList([]const u8){};
    defer keys.deinit(allocator);
    var it = obj.iterator();
    while (it.next()) |e| {
        if (isVolatileHashKey(e.key_ptr.*)) continue;
        try keys.append(allocator, e.key_ptr.*);
    }
    std.mem.sort([]const u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const w = out.writer(allocator);
    try w.writeAll("{");
    for (keys.items, 0..) |k, idx| {
        if (idx > 0) try w.writeAll(",");
        try writeJsonString(w, k);
        try w.writeAll(":");
        const val = obj.get(k).?;
        if (val == .string and val.string.len > 0 and (isLegacyB64Field(k) or isJsonConfigField(k))) {
            var decoded_owned: ?[]u8 = null;
            defer if (decoded_owned) |d| allocator.free(d);
            var cur: []const u8 = val.string;
            if (legacy_b64 and isLegacyB64Field(k)) {
                if (tryDecodeBase64SmartAlloc(allocator, cur)) |dec| {
                    decoded_owned = dec;
                    cur = dec;
                }
            }
            if (isJsonConfigField(k)) {
                const norm_cfg = try normalizeJsonConfigStringAlloc(allocator, cur);
                defer allocator.free(norm_cfg);
                try writeJsonString(w, norm_cfg);
            } else {
                try writeJsonString(w, cur);
            }
        } else {
            try writeSortedJsonValue(w, allocator, val);
        }
    }
    try w.writeAll("}");
    return try out.toOwnedSlice(allocator);
}

const NodesFileDigest = struct {
    count: usize,
    canonical_md5: [32]u8,
    sorted_md5: [32]u8,
    identity_md5: [32]u8,
};

fn md5HexOfLines(lines: []const []const u8) [32]u8 {
    var hasher = std.crypto.hash.Md5.init(.{});
    for (lines) |line| {
        hasher.update(line);
        hasher.update("\n");
    }
    var digest: [16]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

fn computeNodesFileDigest(allocator: std.mem.Allocator, raw: []const u8) !NodesFileDigest {
    var canon_lines = std.ArrayList([]u8){};
    defer {
        for (canon_lines.items) |l| allocator.free(l);
        canon_lines.deinit(allocator);
    }
    var id_lines = std.ArrayList([]u8){};
    defer {
        for (id_lines.items) |l| allocator.free(l);
        id_lines.deinit(allocator);
    }

    var it = std.mem.tokenizeAny(u8, raw, "\r\n");
    while (it.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t");
        if (line.len == 0) continue;
        try canon_lines.append(allocator, try canonicalizeNodeLineForHashAlloc(allocator, line));

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch {
            try id_lines.append(allocator, try allocator.dupe(u8, "\t\t"));
            continue;
        };
        defer parsed.deinit();
        if (parsed.value == .object) {
            const obj = parsed.value.object;
            const t = if (obj.get("type")) |v| (if (v == .string) v.string else "") else "";
            const xp = if (obj.get("xray_prot")) |v| (if (v == .string) v.string else "") else "";
            const nm = if (obj.get("name")) |v| (if (v == .string) v.string else "") else "";
            try id_lines.append(allocator, try std.fmt.allocPrint(allocator, "{s}\t{s}\t{s}", .{ t, xp, nm }));
        } else {
            try id_lines.append(allocator, try allocator.dupe(u8, "\t\t"));
        }
    }

    const canonical_md5 = md5HexOfLines(canon_lines.items);

    const sorted_canon = try allocator.alloc([]const u8, canon_lines.items.len);
    defer allocator.free(sorted_canon);
    for (canon_lines.items, 0..) |l, idx| sorted_canon[idx] = l;
    std.mem.sort([]const u8, sorted_canon, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    const sorted_md5 = md5HexOfLines(sorted_canon);

    const sorted_ids = try allocator.alloc([]const u8, id_lines.items.len);
    defer allocator.free(sorted_ids);
    for (id_lines.items, 0..) |l, idx| sorted_ids[idx] = l;
    std.mem.sort([]const u8, sorted_ids, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    var uniq_ids = std.ArrayList([]const u8){};
    defer uniq_ids.deinit(allocator);
    for (sorted_ids) |l| {
        if (uniq_ids.items.len == 0 or !std.mem.eql(u8, uniq_ids.items[uniq_ids.items.len - 1], l)) {
            try uniq_ids.append(allocator, l);
        }
    }
    const identity_md5 = md5HexOfLines(uniq_ids.items);

    return .{
        .count = canon_lines.items.len,
        .canonical_md5 = canonical_md5,
        .sorted_md5 = sorted_md5,
        .identity_md5 = identity_md5,
    };
}

fn runHashNodes(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);
    const d = try computeNodesFileDigest(allocator, raw);
    const mode = options.mode orelse "canonical";
    const stdout = std.fs.File.stdout().deprecatedWriter();
    if (std.mem.eql(u8, mode, "sorted")) {
        try stdout.print("{s}\n", .{d.sorted_md5});
    } else if (std.mem.eql(u8, mode, "identity")) {
        try stdout.print("{s}\n", .{d.identity_md5});
    } else {
        try stdout.print("{s}\n", .{d.canonical_md5});
    }
}

fn runCompareFiles(allocator: std.mem.Allocator, options: Options) !void {
    const old_path = options.old_input orelse return error.InvalidArguments;
    const new_path = options.new_input orelse return error.InvalidArguments;
    const old_raw = try readInput(allocator, old_path);
    defer allocator.free(old_raw);
    const new_raw = try readInput(allocator, new_path);
    defer allocator.free(new_raw);

    const old_d = try computeNodesFileDigest(allocator, old_raw);
    const new_d = try computeNodesFileDigest(allocator, new_raw);

    const equal = std.mem.eql(u8, &old_d.canonical_md5, &new_d.canonical_md5);
    const reason: []const u8 = if (equal)
        "same"
    else if (std.mem.eql(u8, &old_d.sorted_md5, &new_d.sorted_md5))
        "order_only"
    else if (std.mem.eql(u8, &old_d.identity_md5, &new_d.identity_md5))
        "params_only"
    else if (old_d.count == new_d.count)
        "same_count_identity"
    else
        "count_changed";

    try std.fs.File.stdout().deprecatedWriter().print("{s} {s} {d} {s} {d} {d}\n", .{
        old_d.canonical_md5,
        new_d.canonical_md5,
        @as(u8, if (equal) 1 else 0),
        reason,
        old_d.count,
        new_d.count,
    });
}

fn runNormalizeManual(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const w = out.writer(allocator);

    var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t");
        if (line.len == 0) continue;
        var parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
        defer parsed.deinit();
        if (parsed.value != .object) continue;
        const obj = parsed.value.object;

        try w.writeAll("{");
        var first = true;
        var it = obj.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            const v = entry.value_ptr.*;
            if (std.mem.eql(u8, k, "group") or std.mem.startsWith(u8, k, "_")) continue;
            if (v == .null) continue;
            if (v == .string and v.string.len == 0) continue;

            if (!first) try w.writeAll(",");
            first = false;
            try writeJsonString(w, k);
            try w.writeAll(":");
            if (v == .string and (isLegacyB64Field(k) or isJsonConfigField(k))) {
                var dec_owned: ?[]u8 = null;
                defer if (dec_owned) |d| allocator.free(d);
                var cur: []const u8 = v.string;
                if (isLegacyB64Field(k)) {
                    if (tryDecodeBase64SmartAlloc(allocator, cur)) |dec| {
                        dec_owned = dec;
                        cur = dec;
                    }
                }
                if (isJsonConfigField(k)) {
                    const norm_cfg = try normalizeJsonConfigStringAlloc(allocator, cur);
                    defer allocator.free(norm_cfg);
                    try writeJsonString(w, norm_cfg);
                } else {
                    try writeJsonString(w, cur);
                }
            } else {
                try writeSortedJsonValue(w, allocator, v);
            }
        }
        if (!first) try w.writeAll(",");
        try w.writeAll("\"_b64_mode\":\"raw\",\"_source\":\"manual\"}\n");
    }

    if (options.output) |path| {
        var f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(out.items);
    } else {
        try std.fs.File.stdout().writeAll(out.items);
    }
}

test "Plan A: compare-files detects order_only, params_only, and count_changed" {
    const a = std.testing.allocator;
    const f1 =
        \\{"_id":"1","type":"0","name":"HK-1","server":"1.1.1.1","port":"8388","password":"cHcx","_b64_mode":"legacy","_source":"subscribe"}
        \\{"_id":"2","type":"4","xray_prot":"vless","name":"JP-1","server":"2.2.2.2","port":"443"}
    ;
    const f1_reordered =
        \\{"_id":"99","type":"4","xray_prot":"vless","name":"JP-1","server":"2.2.2.2","port":"443","_rev":"5"}
        \\{"_id":"88","type":"0","name":"HK-1","server":"1.1.1.1","port":"8388","password":"pw1","_b64_mode":"raw","_source":"manual"}
    ;
    const f1_param_changed =
        \\{"type":"0","name":"HK-1","server":"9.9.9.9","port":"8388","password":"pw1","_b64_mode":"raw"}
        \\{"type":"4","xray_prot":"vless","name":"JP-1","server":"2.2.2.2","port":"443"}
    ;
    const d1 = try computeNodesFileDigest(a, f1);
    const d_reord = try computeNodesFileDigest(a, f1_reordered);
    const d_param = try computeNodesFileDigest(a, f1_param_changed);

    try std.testing.expect(!std.mem.eql(u8, &d1.canonical_md5, &d_reord.canonical_md5));
    try std.testing.expectEqualStrings(&d1.sorted_md5, &d_reord.sorted_md5);
    try std.testing.expect(!std.mem.eql(u8, &d1.sorted_md5, &d_param.sorted_md5));
    try std.testing.expectEqualStrings(&d1.identity_md5, &d_param.identity_md5);
}

test "Plan A: writeCompareDiffWithFormat emits formatted Chinese log lines" {
    const a = std.testing.allocator;
    var old_n = try parseCompareNodeAlloc(a, "{\"_id\":\"1\",\"type\":\"4\",\"xray_prot\":\"vless\",\"name\":\"HK-01\",\"server\":\"1.1.1.1\",\"port\":\"443\"}", false);
    defer old_n.deinit(a);
    var new_n = try parseCompareNodeAlloc(a, "{\"type\":\"4\",\"xray_prot\":\"vless\",\"name\":\"HK-01\",\"server\":\"2.2.2.2\",\"port\":\"443\"}", false);
    defer new_n.deinit(a);
    var out = std.ArrayList(u8){};
    defer out.deinit(a);
    const sum = try writeCompareDiffWithFormat(out.writer(a), a, &.{old_n}, &.{new_n}, .log);
    try std.testing.expectEqual(@as(usize, 1), sum.param);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "🟣vless节点：HK-01，发现节点参数改变。") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "ℹ️节点变更分类：参数改变1个，名称改变0个，新增0个，删除0个。") != null);
}

fn detectJsonHasOutbound(allocator: std.mem.Allocator, content: []const u8) bool {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, content, .{}) catch return false;
    defer parsed.deinit();
    switch (parsed.value) {
        .object => |obj| return obj.contains("outbounds") or obj.contains("outbound"),
        .array => |arr| {
            if (arr.items.len == 0) return false;
            if (arr.items[0] != .object) return false;
            return arr.items[0].object.contains("outbounds") or arr.items[0].object.contains("outbound");
        },
        else => return false,
    }
}

fn runJsonlMeta(allocator: std.mem.Allocator, options: Options) !void {
    const action = options.meta_action orelse return error.InvalidArguments;
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var out = std.ArrayList(u8){};
    defer out.deinit(allocator);
    const w = out.writer(allocator);

    if (std.mem.eql(u8, action, "groups")) {
        var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
        while (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t");
            if (line.len == 0) continue;
            var parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch continue;
            defer parsed.deinit();
            if (parsed.value != .object) continue;
            const grp = if (parsed.value.object.get("group")) |v| (if (v == .string and v.string.len > 0) v.string else "null") else "null";
            try w.print("{s}\n", .{grp});
        }
    } else if (std.mem.eql(u8, action, "first-meta")) {
        var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
        if (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t");
            if (line.len > 0) {
                var parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
                defer parsed.deinit();
                if (parsed.value == .object) {
                    const obj = parsed.value.object;
                    const ai = if (obj.get("_airport_identity")) |v| (if (v == .string) v.string else "") else "";
                    const sc = if (obj.get("_source_scope")) |v| (if (v == .string) v.string else "") else "";
                    const uh = if (obj.get("_source_url_hash")) |v| (if (v == .string) v.string else "") else "";
                    const gp = if (obj.get("group")) |v| (if (v == .string) v.string else "") else "";
                    try w.print("{s}\x1f{s}\x1f{s}\x1f{s}\n", .{ ai, sc, uh, gp });
                }
            }
        }
    } else if (std.mem.eql(u8, action, "rewrite-group")) {
        const group_hash = options.group_hash orelse return error.InvalidArguments;
        var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
        while (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t");
            if (line.len == 0) continue;
            var parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
            defer parsed.deinit();
            if (parsed.value != .object) continue;
            var obj = parsed.value.object;
            try obj.put("group", .{ .string = group_hash });
            try writeSortedJsonValue(w, allocator, .{ .object = obj });
            try w.writeAll("\n");
        }
    } else if (std.mem.eql(u8, action, "strip-cache")) {
        var lines = std.mem.tokenizeAny(u8, raw, "\r\n");
        while (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t");
            if (line.len == 0) continue;
            var parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
            defer parsed.deinit();
            if (parsed.value != .object) continue;
            var obj = parsed.value.object;
            _ = obj.swapRemove("_id");
            _ = obj.swapRemove("_rev");
            _ = obj.swapRemove("_updated_at");
            _ = obj.swapRemove("_created_at");
            try writeSortedJsonValue(w, allocator, .{ .object = obj });
            try w.writeAll("\n");
        }
    } else {
        return error.InvalidArguments;
    }

    if (options.output) |path| {
        var f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(out.items);
    } else {
        try std.fs.File.stdout().writeAll(out.items);
    }
}

fn jsonFilledStr(v: ?std.json.Value) ?[]const u8 {
    const val = v orelse return null;
    if (val != .string or val.string.len == 0) return null;
    return val.string;
}

fn jsonNonNegInt(v: ?std.json.Value) bool {
    const val = v orelse return true;
    return switch (val) {
        .integer => |n| n >= 0,
        .float => |f| f >= 0 and @floor(f) == f,
        else => false,
    };
}

fn jsonPortInt(v: ?std.json.Value) ?i64 {
    const val = v orelse return null;
    return switch (val) {
        .integer => |n| if (n >= 1 and n <= 65535) n else null,
        .float => |f| if (f >= 1 and f <= 65535 and @floor(f) == f) @intFromFloat(f) else null,
        else => null,
    };
}

fn splitTopLevelJsonObjectsCompactAlloc(allocator: std.mem.Allocator, raw: []const u8) ![][]u8 {
    const clean = trimBom(raw);
    var docs = std.ArrayList([]u8){};
    errdefer {
        for (docs.items) |d| allocator.free(d);
        docs.deinit(allocator);
    }
    var cur = std.ArrayList(u8){};
    defer cur.deinit(allocator);

    var depth: usize = 0;
    var quoted = false;
    var escaped = false;
    for (clean) |c| {
        if (quoted) {
            try cur.append(allocator, c);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                quoted = false;
            }
            continue;
        }
        if (c == ' ' or c == '\t' or c == '\r' or c == '\n') continue;
        if (depth == 0 and c != '{') continue;
        try cur.append(allocator, c);
        if (c == '"') {
            quoted = true;
        } else if (c == '{' or c == '[') {
            depth += 1;
        } else if (c == '}' or c == ']') {
            if (depth > 0) depth -= 1;
            if (depth == 0 and cur.items.len > 0) {
                try docs.append(allocator, try cur.toOwnedSlice(allocator));
            }
        }
    }
    return try docs.toOwnedSlice(allocator);
}

fn sanitizeControlCharsAlloc(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, text);
    for (out) |*c| {
        if (c.* < 0x20 or c.* == 0x7f) c.* = ' ';
    }
    return out;
}

const XdriveParseOutcome = struct {
    lines: [][]u8,
    total_count: usize,
    kept_count: usize,

    fn deinit(self: *XdriveParseOutcome, allocator: std.mem.Allocator) void {
        for (self.lines) |l| allocator.free(l);
        allocator.free(self.lines);
    }
};

fn isValidXdriveSqlTable(name: []const u8) bool {
    if (name.len == 0 or name.len > 63) return false;
    const c0 = name[0];
    if (!std.ascii.isAlphabetic(c0) and c0 != '_') return false;
    for (name[1..]) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_') return false;
    }
    return true;
}

fn isValidXdriveDbPart(part: []const u8) bool {
    if (part.len == 0 or part.len > 128) return false;
    if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    for (part) |ch| {
        if (ch == '/' or ch == '\\' or ch == '{' or ch == '}' or ch == 0 or ch == '\r' or ch == '\n' or ch == ' ') return false;
    }
    return true;
}

fn validateXdriveDbEndpoint(ep: []const u8) ?enum { sql, redis } {
    if (std.mem.indexOfAny(u8, ep, "?#%@ \t\r\n") != null) return null;
    var rest: []const u8 = "";
    var is_redis = false;
    if (startsWithIgnoreAsciiCase(ep, "postgres://")) {
        rest = ep[11..];
    } else if (startsWithIgnoreAsciiCase(ep, "mysql://")) {
        rest = ep[8..];
    } else if (startsWithIgnoreAsciiCase(ep, "redis://")) {
        rest = ep[8..];
        is_redis = true;
    } else {
        return null;
    }
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
    const hostport = rest[0..slash];
    if (hostport.len == 0 or hostport[hostport.len - 1] == ':') return null;
    const path = rest[slash + 1 ..];
    if (is_redis) {
        if (std.mem.indexOfScalar(u8, path, '/') != null) return null;
        if (!isValidXdriveDbPart(path)) return null;
        _ = std.fmt.parseUnsigned(u32, path, 10) catch return null;
        return .redis;
    }
    const second_slash = std.mem.indexOfScalar(u8, path, '/') orelse return null;
    const db_name = path[0..second_slash];
    const table_name = path[second_slash + 1 ..];
    if (!isValidXdriveDbPart(db_name) or !isValidXdriveSqlTable(table_name)) return null;
    return .sql;
}

fn parseXdriveJsonDocumentsAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
    group: []const u8,
    mode: []const u8,
    exclude_pattern: ?[]const u8,
    include_pattern: ?[]const u8,
    keep_info_node: bool,
    err_writer: anytype,
) !XdriveParseOutcome {
    const clean = trimBom(raw);
    {
        var env = std.json.parseFromSlice(std.json.Value, allocator, clean, .{}) catch {
            try err_writer.writeAll("请输入一个完整的 XDRIVE 客户端 JSON，或由这些配置组成的非空数组。已保留原节点。\n");
            return error.InvalidXdriveEnvelope;
        };
        defer env.deinit();
        const env_ok = switch (env.value) {
            .object => true,
            .array => |arr| blk: {
                if (arr.items.len == 0) break :blk false;
                for (arr.items) |it| {
                    if (it != .object) break :blk false;
                }
                break :blk true;
            },
            else => false,
        };
        if (!env_ok) {
            try err_writer.writeAll("请输入一个完整的 XDRIVE 客户端 JSON，或由这些配置组成的非空数组。已保留原节点。\n");
            return error.InvalidXdriveEnvelope;
        }
    }

    const raw_docs = try splitTopLevelJsonObjectsCompactAlloc(allocator, clean);
    defer {
        for (raw_docs) |d| allocator.free(d);
        allocator.free(raw_docs);
    }

    var exclude_filter = try KeywordFilter.init(allocator, exclude_pattern);
    defer exclude_filter.deinit(allocator);
    var include_filter = try KeywordFilter.init(allocator, include_pattern);
    defer include_filter.deinit(allocator);

    var out_lines = std.ArrayList([]u8){};
    errdefer {
        for (out_lines.items) |l| allocator.free(l);
        out_lines.deinit(allocator);
    }

    for (raw_docs, 0..) |doc_raw, idx| {
        const item_no = idx + 1;
        var parsed = std.json.parseFromSlice(std.json.Value, allocator, doc_raw, .{}) catch {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（字段类型或配置结构），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（字段类型或配置结构），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }
        const doc = parsed.value.object;
        const ob_val = blk: {
            const raw_ob = doc.get("outbound") orelse doc.get("outbounds") orelse break :blk null;
            if (raw_ob == .array) {
                break :blk if (raw_ob.array.items.len > 0 and raw_ob.array.items[0] == .object) raw_ob.array.items[0].object else null;
            }
            break :blk if (raw_ob == .object) raw_ob.object else null;
        };
        if (ob_val == null) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（VLESS / XDRIVE），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }
        const ob = ob_val.?;
        const proto = jsonFilledStr(ob.get("protocol")) orelse "";
        const stream = if (ob.get("streamSettings")) |v| (if (v == .object) v.object else null) else null;
        const network = if (stream) |s| (jsonFilledStr(s.get("network")) orelse "") else "";
        if (!std.mem.eql(u8, proto, "vless") or !std.mem.eql(u8, network, "xdrive")) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（VLESS / XDRIVE），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }
        const sec_val = stream.?.get("security");
        const sec_ok = if (sec_val == null or sec_val.? == .null)
            true
        else if (sec_val.? == .string)
            (sec_val.?.string.len == 0 or std.mem.eql(u8, sec_val.?.string, "none") or std.mem.eql(u8, sec_val.?.string, "tls"))
        else
            false;
        if (!sec_ok) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（传输安全仅支持 TLS 或关闭），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }

        const settings = if (ob.get("settings")) |v| (if (v == .object) v.object else null) else null;
        const vnext0 = blk: {
            const s = settings orelse break :blk null;
            const vn = s.get("vnext") orelse break :blk null;
            if (vn == .array and vn.array.items.len > 0 and vn.array.items[0] == .object) break :blk vn.array.items[0].object;
            break :blk null;
        };
        const address = blk: {
            if (settings) |s| {
                if (jsonFilledStr(s.get("address"))) |a| break :blk a;
            }
            if (vnext0) |vn| break :blk jsonFilledStr(vn.get("address"));
            break :blk null;
        };
        const port = blk: {
            if (settings) |s| {
                if (jsonPortInt(s.get("port"))) |p| break :blk p;
            }
            if (vnext0) |vn| break :blk jsonPortInt(vn.get("port"));
            break :blk null;
        };
        if (address == null or port == null) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（地址或端口），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }

        const user0 = blk: {
            if (vnext0) |vn| {
                const users = vn.get("users") orelse break :blk null;
                if (users == .array and users.array.items.len > 0 and users.array.items[0] == .object) break :blk users.array.items[0].object;
            }
            break :blk null;
        };
        const uid = blk: {
            if (settings) |s| {
                if (jsonFilledStr(s.get("id"))) |v| break :blk v;
            }
            if (user0) |u| break :blk jsonFilledStr(u.get("id"));
            break :blk null;
        };
        const enc = blk: {
            if (settings) |s| {
                if (jsonFilledStr(s.get("encryption"))) |v| break :blk v;
            }
            if (user0) |u| break :blk jsonFilledStr(u.get("encryption"));
            break :blk null;
        };
        const flow = blk: {
            const fv_opt = if (settings != null and settings.?.get("flow") != null)
                settings.?.get("flow")
            else if (user0) |u|
                u.get("flow")
            else
                null;
            if (fv_opt) |fv| {
                if (fv == .string) break :blk fv.string;
                if (fv == .null) break :blk "";
                break :blk "invalid";
            }
            break :blk "";
        };
        if (uid == null or enc == null or std.mem.eql(u8, enc.?, "none") or flow.len > 0) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（UUID、encryption 或 flow），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }

        const mplex = if (settings) |s| (if (s.get("multiplex")) |v| (if (v == .object) v.object else null) else null) else null;
        const legacy_mux = if (ob.get("mux")) |v| (if (v == .object) v.object else null) else null;
        const mux_ok = blk: {
            if (mplex) |mp| {
                const udp443 = if (mp.get("xudpProxyUDP443")) |uv| (if (uv == .string) uv.string else "") else "";
                if (!jsonNonNegInt(mp.get("maxInnerConns")) or !jsonNonNegInt(mp.get("xudpMaxInnerConns")) or std.mem.eql(u8, udp443, "skip")) {
                    break :blk false;
                }
                break :blk true;
            }
            if (legacy_mux) |m| {
                const mux_enabled = if (m.get("enabled")) |ev| (ev == .bool and ev.bool) else false;
                const mux_udp = if (m.get("xudpProxyUDP443")) |uv| (if (uv == .string) uv.string else "") else "";
                if (!mux_enabled or !jsonNonNegInt(m.get("concurrency")) or !jsonNonNegInt(m.get("xudpConcurrency")) or std.mem.eql(u8, mux_udp, "skip")) {
                    break :blk false;
                }
                break :blk true;
            }
            // In Xray v26.12+, flat VLESS XDRIVE auto-enables Multiplex (maxInnerConns=128) when omitted.
            break :blk vnext0 == null;
        };
        if (!mux_ok) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（Mux / Multiplex），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }

        const store = if (stream.?.get("xdriveSettings")) |v| (if (v == .object) v.object else null) else null;
        const store_ok = blk: {
            const st = store orelse break :blk false;
            const svc = jsonFilledStr(st.get("service")) orelse break :blk false;
            const ep_val = jsonFilledStr(st.get("endpoint"));
            const rf_val = jsonFilledStr(st.get("remoteFolder"));
            if (ep_val != null and rf_val != null and !std.mem.eql(u8, ep_val.?, rf_val.?)) break :blk false;
            const top_ep = ep_val orelse rf_val;

            if (std.mem.eql(u8, svc, "template")) {
                const tpl = if (st.get("template")) |v| (if (v == .object) v.object else null) else null;
                const t = tpl orelse break :blk false;
                const put_o = if (t.get("put")) |v| (if (v == .object) v.object else null) else null;
                const get_o = if (t.get("get")) |v| (if (v == .object) v.object else null) else null;
                const del_o = if (t.get("delete")) |v| (if (v == .object) v.object else null) else null;
                const lst_o = if (t.get("list")) |v| (if (v == .object) v.object else null) else null;
                if (put_o == null or get_o == null or del_o == null or lst_o == null) break :blk false;
                break :blk jsonFilledStr(put_o.?.get("url")) != null and
                    jsonFilledStr(get_o.?.get("url")) != null and
                    jsonFilledStr(del_o.?.get("url")) != null and
                    jsonFilledStr(lst_o.?.get("url")) != null and
                    jsonFilledStr(lst_o.?.get("namesRegex")) != null;
            } else if (std.mem.eql(u8, svc, "s3")) {
                const sec = st.get("secrets") orelse break :blk false;
                if (sec != .array or sec.array.items.len < 2 or sec.array.items.len > 3) break :blk false;
                if (jsonFilledStr(sec.array.items[0]) == null or jsonFilledStr(sec.array.items[1]) == null) break :blk false;
                // Xray v26.12.31 unified S3 format: top-level http(s) endpoint + optional s3.{region,prefix}
                if (top_ep) |ep| {
                    if (startsWithIgnoreAsciiCase(ep, "http://") or startsWithIgnoreAsciiCase(ep, "https://")) {
                        if (st.get("s3")) |s3v| {
                            if (s3v != .null and s3v != .object) break :blk false;
                        }
                        break :blk true;
                    }
                }
                // Backward-compatible legacy v26.12.22 S3 format (auto-upgraded at runtime by node-tool)
                if (rf_val == null) break :blk false;
                const s3 = if (st.get("s3")) |v| (if (v == .object) v.object else null) else null;
                const s3o = s3 orelse break :blk false;
                if (jsonFilledStr(s3o.get("bucket")) == null) break :blk false;
                const legacy_ep = jsonFilledStr(s3o.get("endpoint")) orelse break :blk false;
                break :blk startsWithIgnoreAsciiCase(legacy_ep, "http://") or startsWithIgnoreAsciiCase(legacy_ep, "https://");
            } else if (std.mem.eql(u8, svc, "db")) {
                const ep = top_ep orelse break :blk false;
                const kind = validateXdriveDbEndpoint(ep) orelse break :blk false;
                const sec = st.get("secrets") orelse break :blk false;
                if (sec != .array) break :blk false;
                const db_opt = if (st.get("db")) |dv| blk_db: {
                    if (dv == .null) break :blk_db null;
                    if (dv != .object) break :blk false;
                    break :blk_db dv.object;
                } else null;
                if (kind == .redis) {
                    if (sec.array.items.len < 1 or sec.array.items.len > 2) break :blk false;
                    for (sec.array.items) |it| {
                        if (jsonFilledStr(it) == null) break :blk false;
                    }
                    if (db_opt) |d| {
                        if (d.get("prefix")) |pv| {
                            if (pv != .null and (pv != .string or (pv.string.len > 0 and !isValidXdriveDbPart(pv.string)))) break :blk false;
                        }
                        // Redis only supports db.prefix
                        if (d.get("autoCreateTable") != null or d.get("deleteBatchSize") != null or
                            d.get("prefetchCount") != null or d.get("prefetchBytes") != null or
                            d.get("disablePrefetch") != null or d.get("maxOpenConns") != null or
                            d.get("maxIdleConns") != null)
                        {
                            break :blk false;
                        }
                    }
                    break :blk true;
                } else {
                    if (sec.array.items.len != 2) break :blk false;
                    if (jsonFilledStr(sec.array.items[0]) == null or jsonFilledStr(sec.array.items[1]) == null) break :blk false;
                    if (db_opt) |d| {
                        if (jsonFilledStr(d.get("prefix")) != null) break :blk false;
                    }
                    break :blk true;
                }
            } else if (std.mem.eql(u8, svc, "google-drive") or std.mem.eql(u8, svc, "Google Drive")) {
                if (top_ep == null) break :blk false;
                const sec = st.get("secrets") orelse break :blk false;
                if (sec != .array or sec.array.items.len != 3) break :blk false;
                for (sec.array.items) |it| {
                    if (jsonFilledStr(it) == null) break :blk false;
                }
                break :blk true;
            } else if (std.mem.eql(u8, svc, "local")) {
                break :blk top_ep != null;
            }
            break :blk false;
        };
        if (!store_ok) {
            try err_writer.print("第 {d} 个 XDRIVE 配置无效（存储后端参数），本次导入已取消。\n", .{item_no});
            return error.InvalidXdriveItem;
        }

        const raw_name = jsonFilledStr(doc.get("remarks")) orelse jsonFilledStr(ob.get("tag")) orelse blk: {
            break :blk try std.fmt.allocPrint(allocator, "XDRIVE {s}:{d}", .{ address.?, port.? });
        };
        const owns_raw_name = (jsonFilledStr(doc.get("remarks")) == null and jsonFilledStr(ob.get("tag")) == null);
        defer if (owns_raw_name) allocator.free(raw_name);
        const clean_name = try sanitizeControlCharsAlloc(allocator, raw_name);
        defer allocator.free(clean_name);

        var line_buf = std.ArrayList(u8){};
        defer line_buf.deinit(allocator);
        const lw = line_buf.writer(allocator);
        try lw.writeAll("{\"xray_alterid\":\"0\",\"xray_encryption\":\"none\",\"xray_network\":\"tcp\",\"xray_headtype_tcp\":\"none\",\"xray_headtype_kcp\":\"none\",\"xray_headtype_quic\":\"none\",\"xray_grpc_mode\":\"gun\",\"xray_xhttp_mode\":\"auto\",\"xray_network_security\":\"none\",\"type\":\"4\",\"xray_prot\":\"vless\",\"xray_use_json\":\"1\",\"_b64_mode\":\"raw\",\"xray_json\":");
        try writeJsonString(lw, doc_raw);
        try lw.writeAll(",\"name\":");
        try writeJsonString(lw, clean_name);
        try lw.writeAll(",\"server\":");
        try writeJsonString(lw, address.?);
        try lw.writeAll(",\"mode\":");
        try writeJsonString(lw, mode);
        if (group.len > 0) {
            try lw.writeAll(",\"group\":");
            try writeJsonString(lw, group);
        }
        try lw.writeAll("}");

        const rendered = try line_buf.toOwnedSlice(allocator);
        if (exclude_filter.enabled() or include_filter.enabled() or !keep_info_node) {
            var cmp_node = try parseCompareNodeAlloc(allocator, rendered, false);
            defer cmp_node.deinit(allocator);
            if (!(try shouldKeepRenderedNode(allocator, cmp_node, &exclude_filter, &include_filter, keep_info_node))) {
                allocator.free(rendered);
                continue;
            }
        }
        try out_lines.append(allocator, rendered);
    }

    const lines_slice = try out_lines.toOwnedSlice(allocator);
    return .{
        .lines = lines_slice,
        .total_count = raw_docs.len,
        .kept_count = lines_slice.len,
    };
}

fn runParseXdrive(allocator: std.mem.Allocator, options: Options) !void {
    const raw = try readInput(allocator, options.input);
    defer allocator.free(raw);

    var outcome = parseXdriveJsonDocumentsAlloc(
        allocator,
        raw,
        options.group orelse "",
        options.mode orelse "7",
        options.exclude_pattern,
        options.include_pattern,
        options.keep_info_node,
        std.fs.File.stderr().deprecatedWriter(),
    ) catch std.process.exit(1);
    defer outcome.deinit(allocator);

    var out_buf = std.ArrayList(u8){};
    defer out_buf.deinit(allocator);
    for (outcome.lines) |line| {
        try out_buf.appendSlice(allocator, line);
        try out_buf.append(allocator, '\n');
    }
    if (options.output) |path| {
        var f = try std.fs.cwd().createFile(path, .{ .truncate = true });
        defer f.close();
        try f.writeAll(out_buf.items);
    } else {
        try std.fs.File.stdout().writeAll(out_buf.items);
    }
    if (options.output != null) {
        try std.fs.File.stdout().deprecatedWriter().print("total={d} kept={d}\n", .{ outcome.total_count, outcome.kept_count });
    }
}

test "P2-1: KeywordFilter supports POSIX ERE regex alongside region aliases" {
    const a = std.testing.allocator;
    var f = try KeywordFilter.init(a, "^(HK|SG)-[0-9]{1,3}$,日本,[a,b]-test");
    defer f.deinit(a);
    try std.testing.expect(f.matches("HK-01"));
    try std.testing.expect(f.matches("sg-999"));
    try std.testing.expect(!f.matches("HK-1234"));
    try std.testing.expect(!f.matches("US-01"));
    try std.testing.expect(f.matches("🇯🇵 Japan Tokyo 01"));
    try std.testing.expect(f.matches("a-test"));
    try std.testing.expect(f.matches(",-test"));
}

test "P2-4: parseXdriveJsonDocumentsAlloc validates S3 XDRIVE doc and rejects invalid" {
    const a = std.testing.allocator;
    const valid_doc =
        \\{"remarks":"MyXdrive","outbound":{"protocol":"vless","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc"}]}]},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"local","remoteFolder":"/tmp/xd"}},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}}}
    ;
    var err_buf = std.ArrayList(u8){};
    defer err_buf.deinit(a);
    var res = try parseXdriveJsonDocumentsAlloc(a, valid_doc, "grp_1234", "7", null, null, true, err_buf.writer(a));
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res.total_count);
    try std.testing.expectEqual(@as(usize, 1), res.kept_count);
    try std.testing.expect(std.mem.indexOf(u8, res.lines[0], "\"name\":\"MyXdrive\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.lines[0], "\"xray_use_json\":\"1\"") != null);
    try std.testing.expect(detectJsonHasOutbound(a, valid_doc));

    var res_filtered = try parseXdriveJsonDocumentsAlloc(a, valid_doc, "grp_1234", "7", "^MyXdrive$", null, true, err_buf.writer(a));
    defer res_filtered.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_filtered.total_count);
    try std.testing.expectEqual(@as(usize, 0), res_filtered.kept_count);

    // Xray v26.12+ flat settings + settings.multiplex XDRIVE doc
    const flat_doc =
        \\{"remarks":"FlatXdrive","outbound":{"protocol":"vless","settings":{"address":"flat.example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc","multiplex":{"maxInnerConns":128,"xudpMaxInnerConns":16,"xudpProxyUDP443":"reject"}},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"local","remoteFolder":"/tmp/xd"}}}}
    ;
    var res_flat = try parseXdriveJsonDocumentsAlloc(a, flat_doc, "grp_1234", "7", null, null, true, err_buf.writer(a));
    defer res_flat.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_flat.total_count);
    try std.testing.expectEqual(@as(usize, 1), res_flat.kept_count);
    try std.testing.expect(std.mem.indexOf(u8, res_flat.lines[0], "\"name\":\"FlatXdrive\"") != null);

    const bad_doc = "{\"remarks\":\"Bad\",\"outbound\":{\"protocol\":\"vmess\"}}";
    try std.testing.expectError(error.InvalidXdriveItem, parseXdriveJsonDocumentsAlloc(a, bad_doc, "", "7", null, null, true, err_buf.writer(a)));
    try std.testing.expect(std.mem.indexOf(u8, err_buf.items, "VLESS / XDRIVE") != null);

    // Xray v26.12.31 unified S3 format (top-level endpoint + optional s3.{region,prefix})
    const s3_v31 =
        \\{"remarks":"S3v31","outbound":{"protocol":"vless","settings":{"address":"s3.example.org","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc"},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"s3","endpoint":"https://s3.example.org/my-bucket","secrets":["AK","SK"],"s3":{"region":"us-east-1","prefix":"fancyss"}}}}}
    ;
    var res_s3_v31 = try parseXdriveJsonDocumentsAlloc(a, s3_v31, "grp_s3", "7", null, null, true, err_buf.writer(a));
    defer res_s3_v31.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_s3_v31.kept_count);

    // Xray v26.12.31 DB backend (PostgreSQL & Redis)
    const db_pg =
        \\{"remarks":"DBpg","outbound":{"protocol":"vless","settings":{"address":"db.example.org","port":5432,"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc"},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"db","endpoint":"postgres://db.example.org/mydb/objects","secrets":["user","pass"]}}}}
    ;
    var res_pg = try parseXdriveJsonDocumentsAlloc(a, db_pg, "grp_db", "7", null, null, true, err_buf.writer(a));
    defer res_pg.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_pg.kept_count);

    const db_redis =
        \\{"remarks":"DBredis","outbound":{"protocol":"vless","settings":{"address":"r.example.org","port":6379,"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc"},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"db","endpoint":"redis://r.example.org/0","db":{"prefix":"link-a"},"secrets":["pw"]}}}}
    ;
    var res_redis = try parseXdriveJsonDocumentsAlloc(a, db_redis, "grp_db", "7", null, null, true, err_buf.writer(a));
    defer res_redis.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_redis.kept_count);

    // Reject SQL-only db options on Redis
    const db_redis_bad =
        \\{"remarks":"DBredisBad","outbound":{"protocol":"vless","settings":{"address":"r.example.org","port":6379,"id":"11111111-1111-1111-1111-111111111111","encryption":"mlkem768x25519plus.native.0rtt.abc"},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{"service":"db","endpoint":"redis://r.example.org/0","db":{"maxOpenConns":8},"secrets":["pw"]}}}}
    ;
    try std.testing.expectError(error.InvalidXdriveItem, parseXdriveJsonDocumentsAlloc(a, db_redis_bad, "", "7", null, null, true, err_buf.writer(a)));
}

test "Clash YAML supports bare dash sequence items and JSON-style quoted flow-map keys" {
    const a = std.testing.allocator;
    const yaml =
        \\proxies:
        \\  - {"name":"HK-AnyTLS","type":"anytls","server":"hk.example.com","port":443,"password":"pw1","sni":"sni.example.com","alpn":["h2","http/1.1"],"skip-cert-verify":true}
        \\  -
        \\    name: 'TW-Trojan'
        \\    type: trojan
        \\    server: tw.example.com
        \\    port: 443
        \\    password: pw2
        \\    sni: tw.example.com
        \\  -
        \\    name: 'JP-SS'
        \\    type: ss
        \\    server: jp.example.com
        \\    port: 8388
        \\    cipher: aes-256-gcm
        \\    password: pw3
        \\
    ;
    var res = try parseSubscription(a, yaml, .{ .command = .parse_uri_lines });
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 3), res.nodes.items.len);
    try std.testing.expectEqualStrings("anytls", res.nodes.items[0].scheme);
    try std.testing.expectEqualStrings("HK-AnyTLS", res.nodes.items[0].name);
    try std.testing.expectEqualStrings("trojan", res.nodes.items[1].scheme);
    try std.testing.expectEqualStrings("TW-Trojan", res.nodes.items[1].name);
    try std.testing.expectEqualStrings("ss", res.nodes.items[2].scheme);
    try std.testing.expectEqualStrings("JP-SS", res.nodes.items[2].name);
}

test "canonicalizeNodeLineForHashAlloc matches node-tool defaults and unpadded base64 password" {
    const a = std.testing.allocator;
    // VMess parsed cache (missing node-tool defaults) vs DBus stored node (with defaults)
    const vm_cache = "{\"type\":\"3\",\"name\":\"VM1\",\"server\":\"1.2.3.4\",\"port\":\"443\",\"v2ray_network\":\"tcp\",\"mode\":\"7\"}";
    const vm_local = "{\"_id\":\"10\",\"_b64_mode\":\"raw\",\"type\":\"3\",\"name\":\"VM1\",\"server\":\"1.2.3.4\",\"port\":\"443\",\"v2ray_alterid\":\"0\",\"v2ray_security\":\"auto\",\"v2ray_network\":\"tcp\",\"v2ray_headtype_tcp\":\"none\",\"v2ray_headtype_kcp\":\"none\",\"v2ray_headtype_quic\":\"none\",\"v2ray_grpc_mode\":\"multi\",\"v2ray_network_security\":\"none\",\"mode\":\"7\"}";
    const c1 = try canonicalizeNodeLineForHashAlloc(a, vm_cache);
    defer a.free(c1);
    const c2 = try canonicalizeNodeLineForHashAlloc(a, vm_local);
    defer a.free(c2);
    try std.testing.expectEqualStrings(c1, c2);

    // SSR parsed cache (unpadded 11-char base64 password for "12345678") vs DBus stored raw password
    const ssr_cache = "{\"type\":\"1\",\"_source\":\"subscribe\",\"name\":\"SSR1\",\"server\":\"1.2.3.4\",\"port\":\"443\",\"password\":\"MTIzNDU2Nzg\"}";
    const ssr_local = "{\"_id\":\"11\",\"_b64_mode\":\"raw\",\"_source\":\"subscribe\",\"type\":\"1\",\"name\":\"SSR1\",\"server\":\"1.2.3.4\",\"port\":\"443\",\"password\":\"12345678\",\"rss_protocol\":\"origin\",\"rss_obfs\":\"plain\",\"mode\":\"7\"}";
    const s1 = try canonicalizeNodeLineForHashAlloc(a, ssr_cache);
    defer a.free(s1);
    const s2 = try canonicalizeNodeLineForHashAlloc(a, ssr_local);
    defer a.free(s2);
    try std.testing.expectEqualStrings(s1, s2);
}

test "force_secure overrides allowInsecure to false across all protocols and wins over sub_ai_force" {
    const a = std.testing.allocator;
    const input =
        \\trojan://pw1@t.example.com:443?allowInsecure=1&sni=t.example.com#TrojanAI
        \\hy2://pw2@h.example.com:443?insecure=1&sni=h.example.com#Hy2AI
        \\vless://11111111-1111-1111-1111-111111111111@v.example.com:443?security=tls&allowInsecure=1&sni=v.example.com#VlessAI
        \\anytls://pw3@a.example.com:443?insecure=1&sni=a.example.com#AnytlsAI
        \\tuic://11111111-1111-1111-1111-111111111111:pw4@u.example.com:443?allow_insecure=1&sni=u.example.com#TuicAI
        \\
    ;
    var res = try parseSubscription(a, input, .{
        .command = .parse_uri_lines,
        .format = .fancyss,
        .mode = "7",
        .pkg_type = "full",
        .sub_ai_force = true,
        .force_secure = true,
    });
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 5), res.nodes.items.len);

    const opts = Options{
        .command = .parse_uri_lines,
        .format = .fancyss,
        .mode = "7",
        .pkg_type = "full",
        .sub_ai_force = true,
        .force_secure = true,
    };
    for (res.nodes.items) |node| {
        const line = (try buildFancyssNodeJsonAlloc(a, node, opts)).?;
        defer a.free(line);
        try std.testing.expect(std.mem.indexOf(u8, line, "\"trojan_ai\":\"1\"") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "\"hy2_ai\":\"1\"") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "\"xray_network_security_ai\":\"1\"") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "\"anytls_ai\":\"1\"") == null);
        if (std.mem.eql(u8, node.scheme, "tuic")) {
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            const b64 = parsed.value.object.get("tuic_json").?.string;
            const decoded = try decodeBase64SmartAlloc(a, b64);
            defer a.free(decoded);
            var tjson = try std.json.parseFromSlice(std.json.Value, a, decoded, .{});
            defer tjson.deinit();
            const relay = tjson.value.object.get("relay").?.object;
            try std.testing.expectEqual(false, relay.get("skip_cert_verify").?.bool);
        }
    }
}

test "clash yaml vless xhttp download-settings preserves uplink and emits xray_xhttp_extra (#33975)" {
    const a = std.testing.allocator;
    const sample =
        \\proxies:
        \\  - name: xhttp-test
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: up.example
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: packet-up
        \\      path: /up
        \\      host: up.example
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        tls: true
        \\        servername: down.example
        \\        path: /down
        \\        host: down.example
        \\  - name: xhttp-inline
        \\    type: vless
        \\    server: up2.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: up2.example
        \\    network: xhttp
        \\    xhttp-opts: { mode: stream-up, path: /u2, host: up2.example, headers: { User-Agent: MyUA }, reuse-settings: { max-concurrency: "16-32", h-keep-alive-period: 30 }, download-settings: { server: down2.example, port: 8443, tls: true, servername: down2.example, path: /d2, host: down2.example, alpn: [h2, http/1.1], client-fingerprint: chrome } }
        \\  - name: xhttp-reality-dl
        \\    type: vless
        \\    server: up3.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: up3.example
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: packet-up
        \\      path: /u3
        \\      host: up3.example
        \\      unknown-nested:
        \\        host: evil.example
        \\        path: /evil
        \\      download-settings:
        \\        server: down3.example
        \\        port: 9443
        \\        servername: www.microsoft.com
        \\        client-fingerprint: firefox
        \\        path: /d3
        \\        reality-opts:
        \\          public-key: pubkey123
        \\          short-id: abcd
        \\
    ;
    const opts = Options{
        .command = .parse_uri_lines,
        .format = .fancyss,
        .mode = "7",
        .pkg_type = "full",
    };
    var res = try parseSubscription(a, sample, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 3), res.nodes.items.len);

    // 1. Exact issue #33975 minimal repro
    const line1 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[0], opts)).?;
    defer a.free(line1);
    var p1 = try std.json.parseFromSlice(std.json.Value, a, line1, .{});
    defer p1.deinit();
    const o1 = p1.value.object;
    try std.testing.expectEqualStrings("up.example", o1.get("server").?.string);
    try std.testing.expectEqualStrings("443", o1.get("port").?.string);
    try std.testing.expectEqualStrings("up.example", o1.get("xray_network_host").?.string);
    try std.testing.expectEqualStrings("/up", o1.get("xray_network_path").?.string);
    try std.testing.expectEqualStrings("packet-up", o1.get("xray_xhttp_mode").?.string);
    const extra1_str = o1.get("xray_xhttp_extra").?.string;
    var ex1 = try std.json.parseFromSlice(std.json.Value, a, extra1_str, .{});
    defer ex1.deinit();
    const dl1 = ex1.value.object.get("downloadSettings").?.object;
    try std.testing.expectEqualStrings("down.example", dl1.get("address").?.string);
    try std.testing.expectEqual(@as(i64, 8443), dl1.get("port").?.integer);
    try std.testing.expectEqualStrings("xhttp", dl1.get("network").?.string);
    try std.testing.expectEqualStrings("tls", dl1.get("security").?.string);
    try std.testing.expectEqualStrings("down.example", dl1.get("tlsSettings").?.object.get("serverName").?.string);
    try std.testing.expectEqualStrings("/down", dl1.get("xhttpSettings").?.object.get("path").?.string);
    try std.testing.expectEqualStrings("down.example", dl1.get("xhttpSettings").?.object.get("host").?.string);

    // 2. Inline flow map with headers + reuse-settings + download-settings
    const line2 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[1], opts)).?;
    defer a.free(line2);
    var p2 = try std.json.parseFromSlice(std.json.Value, a, line2, .{});
    defer p2.deinit();
    const o2 = p2.value.object;
    try std.testing.expectEqualStrings("up2.example", o2.get("xray_network_host").?.string);
    try std.testing.expectEqualStrings("/u2", o2.get("xray_network_path").?.string);
    var ex2 = try std.json.parseFromSlice(std.json.Value, a, o2.get("xray_xhttp_extra").?.string, .{});
    defer ex2.deinit();
    try std.testing.expectEqualStrings("MyUA", ex2.value.object.get("headers").?.object.get("User-Agent").?.string);
    try std.testing.expectEqualStrings("16-32", ex2.value.object.get("xmux").?.object.get("maxConcurrency").?.string);
    try std.testing.expectEqual(@as(i64, 30), ex2.value.object.get("xmux").?.object.get("hKeepAlivePeriod").?.integer);
    const dl2 = ex2.value.object.get("downloadSettings").?.object;
    try std.testing.expectEqualStrings("down2.example", dl2.get("address").?.string);
    try std.testing.expectEqualStrings("chrome", dl2.get("tlsSettings").?.object.get("fingerprint").?.string);
    try std.testing.expectEqual(@as(usize, 2), dl2.get("tlsSettings").?.object.get("alpn").?.array.items.len);

    // 3. REALITY download-settings + unknown nested section does NOT overwrite uplink host/path
    const line3 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[2], opts)).?;
    defer a.free(line3);
    var p3 = try std.json.parseFromSlice(std.json.Value, a, line3, .{});
    defer p3.deinit();
    const o3 = p3.value.object;
    try std.testing.expectEqualStrings("up3.example", o3.get("xray_network_host").?.string);
    try std.testing.expectEqualStrings("/u3", o3.get("xray_network_path").?.string);
    var ex3 = try std.json.parseFromSlice(std.json.Value, a, o3.get("xray_xhttp_extra").?.string, .{});
    defer ex3.deinit();
    const dl3 = ex3.value.object.get("downloadSettings").?.object;
    try std.testing.expectEqualStrings("reality", dl3.get("security").?.string);
    try std.testing.expectEqualStrings("pubkey123", dl3.get("realitySettings").?.object.get("publicKey").?.string);
    try std.testing.expectEqualStrings("abcd", dl3.get("realitySettings").?.object.get("shortId").?.string);
    try std.testing.expectEqualStrings("up3.example", dl3.get("xhttpSettings").?.object.get("host").?.string);
    try std.testing.expectEqualStrings("/d3", dl3.get("xhttpSettings").?.object.get("path").?.string);
}

test "clash yaml xhttp download-settings respects force_secure and filter-xray-retired" {
    const a = std.testing.allocator;
    const sample =
        \\proxies:
        \\  - name: xhttp-ai-dl
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: up.example
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: packet-up
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        tls: true
        \\        skip-cert-verify: true
        \\        servername: down.example
        \\        path: /down
        \\
    ;
    const opts_default = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full" };
    var res1 = try parseSubscription(a, sample, opts_default);
    defer res1.deinit(a);
    const line1 = (try buildFancyssNodeJsonAlloc(a, res1.nodes.items[0], opts_default)).?;
    defer a.free(line1);
    var p1 = try std.json.parseFromSlice(std.json.Value, a, line1, .{});
    defer p1.deinit();
    var chk1 = try checkXrayRetiredNodeAlloc(a, p1.value.object);
    defer chk1.deinit(a);
    try std.testing.expect(chk1.warn_reason != null);

    const opts_secure = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full", .force_secure = true };
    var res2 = try parseSubscription(a, sample, opts_secure);
    defer res2.deinit(a);
    const line2 = (try buildFancyssNodeJsonAlloc(a, res2.nodes.items[0], opts_secure)).?;
    defer a.free(line2);
    var p2 = try std.json.parseFromSlice(std.json.Value, a, line2, .{});
    defer p2.deinit();
    var chk2 = try checkXrayRetiredNodeAlloc(a, p2.value.object);
    defer chk2.deinit(a);
    try std.testing.expect(chk2.warn_reason == null and chk2.hard_reason == null);
}

test "clash yaml vless xhttp download-settings inherits REALITY and SNI like Mihomo (#33980)" {
    const a = std.testing.allocator;
    const sample =
        \\proxies:
        \\  - name: sample-a-tls-true
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: sni.example
        \\    client-fingerprint: chrome
        \\    reality-opts:
        \\      public-key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        \\      short-id: "1234"
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        tls: true
        \\        path: /down
        \\  - name: sample-b-tls-omitted
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: sni.example
        \\    client-fingerprint: chrome
        \\    reality-opts:
        \\      public-key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        \\      short-id: "1234"
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        path: /down
        \\  - name: sample-c-explicit-override
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: sni.example
        \\    client-fingerprint: chrome
        \\    reality-opts:
        \\      public-key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        \\      short-id: "1234"
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        tls: true
        \\        servername: down-sni.example
        \\        client-fingerprint: firefox
        \\        path: /down
        \\        reality-opts:
        \\          public-key: "DOWNLINK_PUBKEY"
        \\  - name: sample-d-empty-reality-opts-plain-tls
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: sni.example
        \\    client-fingerprint: chrome
        \\    reality-opts:
        \\      public-key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        \\      short-id: "1234"
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        tls: true
        \\        reality-opts: {}
        \\        path: /down
        \\  - name: sample-e-tls-false
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: sni.example
        \\    reality-opts:
        \\      public-key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        \\      short-id: "1234"
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 80
        \\        tls: false
        \\        path: /down
        \\  - name: sample-f-plain-tls-sni-inherit
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-4333-8444-555555555555
        \\    tls: true
        \\    servername: tls-sni.example
        \\    network: xhttp
        \\    xhttp-opts:
        \\      mode: auto
        \\      path: /up
        \\      download-settings:
        \\        server: down.example
        \\        port: 8443
        \\        path: /down
        \\
    ;
    for ([_][]const u8{ "full", "lite" }) |pkg| {
        const opts = Options{
            .command = .parse_uri_lines,
            .format = .fancyss,
            .mode = "7",
            .pkg_type = pkg,
        };
        var res = try parseSubscription(a, sample, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 6), res.nodes.items.len);

        // Sample A (dl.tls=true, no reality-opts, no servername) & Sample B (dl.tls omitted):
        // both inherit REALITY (publicKey + shortId) and SNI from main connection.
        for ([_]usize{ 0, 1 }) |idx| {
            const line = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[idx], opts)).?;
            defer a.free(line);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            const obj = parsed.value.object;
            try std.testing.expectEqualStrings("up.example", obj.get("server").?.string);
            try std.testing.expectEqualStrings("/up", obj.get("xray_network_path").?.string);
            var ex = try std.json.parseFromSlice(std.json.Value, a, obj.get("xray_xhttp_extra").?.string, .{});
            defer ex.deinit();
            const dl = ex.value.object.get("downloadSettings").?.object;
            try std.testing.expectEqualStrings("down.example", dl.get("address").?.string);
            try std.testing.expectEqual(@as(i64, 8443), dl.get("port").?.integer);
            try std.testing.expectEqualStrings("reality", dl.get("security").?.string);
            const rs = dl.get("realitySettings").?.object;
            try std.testing.expectEqualStrings("sni.example", rs.get("serverName").?.string);
            try std.testing.expectEqualStrings("chrome", rs.get("fingerprint").?.string);
            try std.testing.expectEqualStrings("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", rs.get("publicKey").?.string);
            try std.testing.expectEqualStrings("1234", rs.get("shortId").?.string);
            try std.testing.expectEqualStrings("/down", dl.get("xhttpSettings").?.object.get("path").?.string);
        }

        // Sample C: explicit downlink reality-opts + servername overrides main without leaking main shortId
        {
            const line = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[2], opts)).?;
            defer a.free(line);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            var ex = try std.json.parseFromSlice(std.json.Value, a, parsed.value.object.get("xray_xhttp_extra").?.string, .{});
            defer ex.deinit();
            const dl = ex.value.object.get("downloadSettings").?.object;
            try std.testing.expectEqualStrings("reality", dl.get("security").?.string);
            const rs = dl.get("realitySettings").?.object;
            try std.testing.expectEqualStrings("down-sni.example", rs.get("serverName").?.string);
            try std.testing.expectEqualStrings("firefox", rs.get("fingerprint").?.string);
            try std.testing.expectEqualStrings("DOWNLINK_PUBKEY", rs.get("publicKey").?.string);
            try std.testing.expect(rs.get("shortId") == null);
        }

        // Sample D: explicit empty reality-opts: {} clears inherited REALITY and uses plain TLS + inherited SNI
        {
            const line = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[3], opts)).?;
            defer a.free(line);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            var ex = try std.json.parseFromSlice(std.json.Value, a, parsed.value.object.get("xray_xhttp_extra").?.string, .{});
            defer ex.deinit();
            const dl = ex.value.object.get("downloadSettings").?.object;
            try std.testing.expectEqualStrings("tls", dl.get("security").?.string);
            try std.testing.expect(dl.get("realitySettings") == null);
            try std.testing.expectEqualStrings("sni.example", dl.get("tlsSettings").?.object.get("serverName").?.string);
        }

        // Sample E: explicit tls: false disables TLS/REALITY on downlink
        {
            const line = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[4], opts)).?;
            defer a.free(line);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            var ex = try std.json.parseFromSlice(std.json.Value, a, parsed.value.object.get("xray_xhttp_extra").?.string, .{});
            defer ex.deinit();
            const dl = ex.value.object.get("downloadSettings").?.object;
            try std.testing.expectEqualStrings("none", dl.get("security").?.string);
            try std.testing.expect(dl.get("realitySettings") == null);
            try std.testing.expect(dl.get("tlsSettings") == null);
        }

        // Sample F: plain TLS uplink inherits servername into downlink tlsSettings even when dl.server differs
        {
            const line = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[5], opts)).?;
            defer a.free(line);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            var ex = try std.json.parseFromSlice(std.json.Value, a, parsed.value.object.get("xray_xhttp_extra").?.string, .{});
            defer ex.deinit();
            const dl = ex.value.object.get("downloadSettings").?.object;
            try std.testing.expectEqualStrings("tls", dl.get("security").?.string);
            try std.testing.expectEqualStrings("tls-sni.example", dl.get("tlsSettings").?.object.get("serverName").?.string);
        }
    }
}

test "extract-dns parses proxy-server-nameserver-policy without mixing into default list (#33976)" {
    const a = std.testing.allocator;
    const sample =
        \\dns:
        \\  proxy-server-nameserver:
        \\    - https://default.example/dns-query
        \\    - 223.5.5.5
        \\  proxy-server-nameserver-policy:
        \\    "+.special.example":
        \\      - https://resolver.example:8443/team/dns-query
        \\    "exact.one.example,*.wild.example": [https://r2.example/custom]
        \\    "geosite:cn": 223.5.5.5
        \\    "single.example": tls://dot.example:853
        \\
    ;
    const urls = try extractClashDnsUrlsAlloc(a, sample, "proxy-server-nameserver", true);
    defer {
        for (urls) |u| a.free(u);
        a.free(urls);
    }
    try std.testing.expectEqual(@as(usize, 1), urls.len);
    try std.testing.expectEqualStrings("https://default.example/dns-query", urls[0]);

    const policies = try extractClashDnsPolicyLinesAlloc(a, sample, "proxy-server-nameserver-policy");
    defer {
        for (policies) |p| a.free(p);
        a.free(policies);
    }
    try std.testing.expectEqual(@as(usize, 4), policies.len);
    try std.testing.expectEqualStrings("policy=*.wild.example|https://r2.example/custom", policies[0]);
    try std.testing.expectEqualStrings("policy=+.special.example|https://resolver.example:8443/team/dns-query", policies[1]);
    try std.testing.expectEqualStrings("policy=exact.one.example|https://r2.example/custom", policies[2]);
    try std.testing.expectEqualStrings("policy=single.example|tls://dot.example:853", policies[3]);
}

test "default node mode is 7 (xray shunt) unless specified or unsupported protocol" {
    const a = std.testing.allocator;
    const sample =
        \\vless://11111111-2222-3333-4444-555555555555@v.example:443?security=tls#VLESSNode
        \\naive+https://u:p@n.example:443#NaiveNode
        \\ss://YWVzLTI1Ni1nY206cGFzcw==@s.example:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Da.com#SSTlsNode
        \\
    ;
    const opts_unspecified = Options{ .command = .parse_uri_lines, .format = .fancyss, .pkg_type = "full" };
    var res = try parseSubscription(a, sample, opts_unspecified);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 3), res.nodes.items.len);

    const j0 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[0], opts_unspecified)).?;
    defer a.free(j0);
    const j1 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[1], opts_unspecified)).?;
    defer a.free(j1);
    const j2 = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[2], opts_unspecified)).?;
    defer a.free(j2);
    try std.testing.expect(std.mem.indexOf(u8, j0, "\"mode\":\"7\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, j1, "\"mode\":\"2\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, j2, "\"mode\":\"2\"") != null);

    const opts_explicit = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "1", .pkg_type = "full" };
    const j0_exp = (try buildFancyssNodeJsonAlloc(a, res.nodes.items[0], opts_explicit)).?;
    defer a.free(j0_exp);
    try std.testing.expect(std.mem.indexOf(u8, j0_exp, "\"mode\":\"1\"") != null);
}

test "xhttp downloadSettings uniformly honors force_secure and ignores sub_ai_force on VLESS (audit B7)" {
    const a = std.testing.allocator;
    // 1. VLESS URI with extra.downloadSettings.tlsSettings.allowInsecure=true
    const uri =
        "vless://11111111-2222-3333-4444-555555555555@up.example:443?type=xhttp&security=tls&allowInsecure=1&sni=up.example&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22dl.example%22%2C%22port%22%3A443%2C%22network%22%3A%22xhttp%22%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22serverName%22%3A%22dl.example%22%2C%22allowInsecure%22%3Atrue%7D%7D%7D#XhttpUriAI\n";
    const opts_fs = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full", .force_secure = true, .sub_ai_force = true };
    var res_fs = try parseSubscription(a, uri, opts_fs);
    defer res_fs.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_fs.nodes.items.len);
    const j_fs = (try buildFancyssNodeJsonAlloc(a, res_fs.nodes.items[0], opts_fs)).?;
    defer a.free(j_fs);
    try std.testing.expect(std.mem.indexOf(u8, j_fs, "xray_network_security_ai") == null);
    try std.testing.expect(std.mem.indexOf(u8, j_fs, "allowInsecure") == null);
    try std.testing.expect(std.mem.indexOf(u8, j_fs, "dl.example") != null);

    // 2. Clash VLESS XHTTP with explicit skip-cert-verify: false under --sub-ai 1 must NOT inject allowInsecure: true
    const clash =
        \\proxies:
        \\  - name: ClashXhttpTls
        \\    type: vless
        \\    server: up.example
        \\    port: 443
        \\    uuid: 11111111-2222-3333-4444-555555555555
        \\    tls: true
        \\    servername: up.example
        \\    skip-cert-verify: false
        \\    network: xhttp
        \\    xhttp-opts:
        \\      path: /x
        \\      download-settings:
        \\        server: dl.example
        \\        port: 8443
        \\        tls: true
        \\        servername: dl.example
        \\        skip-cert-verify: false
        \\
    ;
    const opts_ai = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full", .sub_ai_force = true };
    var res_ai = try parseSubscription(a, clash, opts_ai);
    defer res_ai.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res_ai.nodes.items.len);
    const j_ai = (try buildFancyssNodeJsonAlloc(a, res_ai.nodes.items[0], opts_ai)).?;
    defer a.free(j_ai);
    try std.testing.expect(std.mem.indexOf(u8, j_ai, "allowInsecure") == null);
}

test "Shadowrocket anytls peer+hpkp, Clash anytls fingerprint, and Shadowrocket vmess ws+obfsParam+peer" {
    const a = std.testing.allocator;
    const pin = "33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87";
    const sr_input =
        "anytls://pw1@a.example.com:443?peer=cdn.example.net&insecure=0&alpn=h2&udp=1&hpkp=33%3A28%3A5C%3A58%3A23%3A56%3A16%3A6C%3A64%3A58%3A39%3A21%3AF9%3ACF%3A98%3A17%3AB1%3A3F%3A3D%3A85%3A12%3A70%3ACB%3AE2%3A01%3AA9%3A42%3AED%3A83%3AAF%3A08%3A87#SR-AnyTLS\n" ++
        "vmess://YXV0bzoxMTExMTExMS0yMjIyLTQzMzMtODQ0NC01NTU1NTU1NTU1NTVAY2ZuLmV4YW1wbGUuY29tOjQ0Mw==?tfo=1&remark=SR-VMess-WS&alterId=0&tls=1&peer=cf.example.net&obfs=websocket&path=%2Fws%2F1%3Fed%3D4096&obfsParam=cf.example.net\n";

    const opts_fs = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full", .force_secure = true, .include_raw = true };
    var sr_res = try parseSubscription(a, sr_input, opts_fs);
    defer sr_res.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), sr_res.nodes.items.len);

    const at_json = (try buildFancyssNodeJsonAlloc(a, sr_res.nodes.items[0], opts_fs)).?;
    defer a.free(at_json);
    try std.testing.expect(std.mem.indexOf(u8, at_json, "\"anytls_sni\":\"cdn.example.net\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, at_json, "\"anytls_pcs\":\"" ++ pin ++ "\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, at_json, "\"anytls_ai\":\"1\"") == null);

    const vm_json = (try buildFancyssNodeJsonAlloc(a, sr_res.nodes.items[1], opts_fs)).?;
    defer a.free(vm_json);
    try std.testing.expect(std.mem.indexOf(u8, vm_json, "_network\":\"ws\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, vm_json, "_network_host\":\"cf.example.net\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, vm_json, "_network_security\":\"tls\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, vm_json, "_network_security_sni\":\"cf.example.net\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, vm_json, "_network_path\":\"/ws/1?ed=4096\"") != null);

    const clash_input =
        \\proxies:
        \\  - { name: 'Clash-AnyTLS', type: anytls, server: a.example.com, port: 443, password: pw1, skip-cert-verify: false, sni: cdn.example.net, fingerprint: '33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87' }
        \\
    ;
    var cl_res = try parseSubscription(a, clash_input, opts_fs);
    defer cl_res.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), cl_res.nodes.items.len);
    const cl_json = (try buildFancyssNodeJsonAlloc(a, cl_res.nodes.items[0], opts_fs)).?;
    defer a.free(cl_json);
    try std.testing.expect(std.mem.indexOf(u8, cl_json, "\"anytls_sni\":\"cdn.example.net\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, cl_json, "\"anytls_pcs\":\"" ++ pin ++ "\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, cl_json, "\"anytls_ai\":\"1\"") == null);
    try std.testing.expect(isInfoNodeName("距离下次重置剩余：16 天"));
}

test "detect and parse clash yaml when proxies appears after 4096 bytes (#33982)" {
    const a = std.testing.allocator;
    const opts_fs = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full" };

    for ([_]usize{ 0, 220 }) |comment_lines| {
        var buf = std.ArrayList(u8){};
        defer buf.deinit(a);
        try buf.appendSlice(a, "mode: rule\n");
        var i: usize = 0;
        while (i < comment_lines) : (i += 1) {
            try buf.appendSlice(a, "# 0123456789abcdef\n");
        }
        try buf.appendSlice(a,
            \\proxies:
            \\  - name: demo
            \\    type: vless
            \\    server: example.org
            \\    port: 443
            \\    uuid: 123e4567-e89b-12d3-a456-426614174000
            \\
        );

        const info = try detectContentInfo(a, buf.items);
        defer a.free(info.content);
        try std.testing.expectEqual(InputKind.clash_yaml, info.kind);

        var res = try parseSubscription(a, buf.items, opts_fs);
        defer res.deinit(a);
        try std.testing.expectEqual(InputKind.clash_yaml, res.kind);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        try std.testing.expectEqualStrings("demo", res.nodes.items[0].name);
    }

    // Long dns section (>8KB) before proxies must also be detected and parsed.
    {
        var buf = std.ArrayList(u8){};
        defer buf.deinit(a);
        try buf.appendSlice(a, "mode: rule\ndns:\n  enable: true\n  fake-ip-filter:\n");
        var i: usize = 0;
        while (i < 400) : (i += 1) {
            try buf.appendSlice(a, "    - '*.internal-service-example.local'\n");
        }
        try buf.appendSlice(a,
            \\proxies:
            \\  - { name: 'after-dns', type: vless, server: example.org, port: 443, uuid: '123e4567-e89b-12d3-a456-426614174000' }
            \\
        );
        try std.testing.expect(buf.items.len > 8192);
        const info = try detectContentInfo(a, buf.items);
        defer a.free(info.content);
        try std.testing.expectEqual(InputKind.clash_yaml, info.kind);

        var res = try parseSubscription(a, buf.items, opts_fs);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        try std.testing.expectEqualStrings("after-dns", res.nodes.items[0].name);
    }

    // Commented-out proxies or non-Clash proxies mapping must NOT be treated as Clash YAML.
    {
        const commented =
            \\# mode: rule
            \\# port: 7890
            \\# proxies:
            \\#   - name: fake
            \\#     type: vless
            \\#     server: example.org
            \\#     port: 443
            \\plain text body
            \\
        ;
        try std.testing.expect(!looksLikeClashYaml(commented));
        const info = try detectContentInfo(a, commented);
        defer a.free(info.content);
        try std.testing.expectEqual(InputKind.unknown, info.kind);
    }
    {
        const non_clash =
            \\proxies:
            \\  http: http://127.0.0.1:8080
            \\  https: http://127.0.0.1:8080
            \\
        ;
        try std.testing.expect(!looksLikeClashYaml(non_clash));
    }
}

test "sanitize node names from percent-encoded control chars and invalid utf8" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full" };
    const uri = "vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls#%F0%9F%87%AD%F0%9F%87%B0%20HK%0D%0A01%00%0A";
    var res = try parseSubscription(a, uri, opts);
    defer res.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
    const nm = res.nodes.items[0].name;
    try std.testing.expect(std.mem.indexOfAny(u8, nm, "\x00\r\n") == null);
    try std.testing.expect(std.unicode.utf8ValidateSlice(nm));
    try std.testing.expectEqualStrings("🇭🇰 HK  01", nm);
}

test "3x-ui VLESS/Trojan/VMess/SS edge cases: trailing slash, bare percent, null/double-encoded extra, mobile spaces, and failure diagnostics" {
    const a = std.testing.allocator;
    const opts = Options{ .command = .parse_uri_lines, .format = .fancyss, .mode = "7", .pkg_type = "full" };

    // 1. VLESS with trailing slash before ?, bare % in remark & spx, and zero-width space wrapper
    {
        const uri = "\xe2\x80\x8bvless://11111111-1111-1111-1111-111111111111@1.2.3.4:443/?type=tcp&encryption=none&security=reality&pbk=AbCdEf&fp=chrome&sni=www.yahoo.com&sid=1234&spx=/abc%xyz&flow=xtls-rprx-vision#3xui-50%可用\xc2\xa0";
        var res = try parseSubscription(a, uri, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        try std.testing.expectEqualStrings("1.2.3.4", res.nodes.items[0].server);
        try std.testing.expectEqual(@as(u16, 443), res.nodes.items[0].port);
        try std.testing.expectEqualStrings("/abc%xyz", res.nodes.items[0].spider_x.?);
        try std.testing.expectEqualStrings("3xui-50%可用", res.nodes.items[0].name);
    }

    // 2. VLESS XHTTP with extra=null, extra="", and double-encoded extra=%257B...%257D
    {
        const uri_null = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&extra=null&fm=null&security=tls#xhttp-null";
        var res1 = try parseSubscription(a, uri_null, opts);
        defer res1.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res1.nodes.items.len);
        try std.testing.expect(res1.nodes.items[0].xhttp_extra == null);
        try std.testing.expect(res1.nodes.items[0].finalmask == null);

        const uri_dbl = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&extra=%257B%2522xPaddingBytes%2522%253A%2522100-1000%2522%257D&security=tls#xhttp-dbl";
        var res2 = try parseSubscription(a, uri_dbl, opts);
        defer res2.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res2.nodes.items.len);
        try std.testing.expectEqualStrings("{\"xPaddingBytes\":\"100-1000\"}", res2.nodes.items[0].xhttp_extra.?);
    }

    // 3. Trojan trailing slash, VMess with #fragment, SS SIP002 password with @, uppercase scheme
    {
        const uri_tj = "TROJAN://pass123@1.2.3.4:443/?type=tcp&security=tls&sni=example.com#tj-slash";
        var res_tj = try parseSubscription(a, uri_tj, opts);
        defer res_tj.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res_tj.nodes.items.len);
        try std.testing.expectEqual(@as(u16, 443), res_tj.nodes.items[0].port);

        // base64 of {"v":"2","ps":"","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"tcp"}
        const uri_vm = "vmess://eyJ2IjoiMiIsInBzIjoiIiwiYWRkIjoiMS4yLjMuNCIsInBvcnQiOjQ0MywiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEiLCJuZXQiOiJ0Y3AifQ==#vm-frag";
        var res_vm = try parseSubscription(a, uri_vm, opts);
        defer res_vm.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res_vm.nodes.items.len);
        try std.testing.expectEqualStrings("vm-frag", res_vm.nodes.items[0].name);

        // base64url of "aes-256-gcm:pass@word"
        const uri_ss = "ss://YWVzLTI1Ni1nY206cGFzc0B3b3Jk@1.2.3.4:8388?type=tcp#ss-at";
        var res_ss = try parseSubscription(a, uri_ss, opts);
        defer res_ss.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res_ss.nodes.items.len);
        try std.testing.expectEqualStrings("pass@word", res_ss.nodes.items[0].password.?);
    }

    // 4. Invalid VLESS records sanitized diagnostic without leaking host/uuid
    {
        const bad_uri = "vless://secret-uuid-1234@secret.host.example:99999?type=tcp#bad-port";
        var res_bad = try parseSubscription(a, bad_uri, opts);
        defer res_bad.deinit(a);
        try std.testing.expectEqual(@as(usize, 0), res_bad.nodes.items.len);
        try std.testing.expectEqual(@as(usize, 1), res_bad.invalid_notices.items.len);
        try std.testing.expectEqualStrings("vless", res_bad.invalid_notices.items[0].schemeSlice());
        try std.testing.expect(std.mem.indexOf(u8, res_bad.invalid_notices.items[0].reason, "端口") != null);
        try std.testing.expect(std.mem.indexOf(u8, res_bad.invalid_notices.items[0].reason, "secret") == null);
    }
}

test "parse mieru uris, official protobuf link, clash yaml, and render fancyss json" {
    const a = std.testing.allocator;
    const opts = Options{
        .command = .parse_uri_lines,
        .format = .fancyss,
        .mode = "7",
        .pkg_type = "lite",
    };

    // 1. Official mierus:// multi-binding link (single port + port range + TCP + UDP)
    {
        const uri = "mierus://baozi:manlianpenfen@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&mtu=1400&multiplexing=MULTIPLEXING_HIGH&port=6666&port=9998-9999&profile=LA-Node&protocol=TCP&protocol=UDP";
        var res = try parseSubscription(a, uri, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 2), res.nodes.items.len);

        const n0 = res.nodes.items[0];
        try std.testing.expectEqualStrings("mieru", n0.scheme);
        try std.testing.expectEqualStrings("LA-Node:6666/TCP", n0.name);
        try std.testing.expectEqualStrings("1.2.3.4", n0.server);
        try std.testing.expectEqual(@as(u16, 6666), n0.port);
        try std.testing.expect(n0.mieru_port_range == null);
        try std.testing.expectEqualStrings("TCP", n0.mieru_transport.?);
        try std.testing.expectEqualStrings("baozi", n0.username.?);
        try std.testing.expectEqualStrings("manlianpenfen", n0.password.?);
        try std.testing.expectEqualStrings("MULTIPLEXING_HIGH", n0.mieru_mux.?);
        try std.testing.expectEqualStrings("HANDSHAKE_NO_WAIT", n0.mieru_handshake.?);
        try std.testing.expectEqual(@as(u16, 1400), n0.mieru_mtu.?);

        const n1 = res.nodes.items[1];
        try std.testing.expectEqualStrings("LA-Node:9998-9999/UDP", n1.name);
        try std.testing.expectEqual(@as(u16, 9998), n1.port);
        try std.testing.expectEqualStrings("9998-9999", n1.mieru_port_range.?);
        try std.testing.expectEqualStrings("UDP", n1.mieru_transport.?);

        const json1 = (try buildFancyssNodeJsonAlloc(a, n1, opts)).?;
        defer a.free(json1);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, json1, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqualStrings("11", obj.get("type").?.string);
        try std.testing.expectEqualStrings("1.2.3.4", obj.get("mieru_server").?.string);
        try std.testing.expectEqualStrings("9998-9999", obj.get("mieru_port").?.string);
        try std.testing.expectEqualStrings("UDP", obj.get("mieru_transport").?.string);
        try std.testing.expectEqualStrings("baozi", obj.get("mieru_user").?.string);
        try std.testing.expectEqualStrings("manlianpenfen", obj.get("mieru_pass").?.string);
        try std.testing.expectEqualStrings("MULTIPLEXING_HIGH", obj.get("mieru_mux").?.string);
        try std.testing.expectEqualStrings("HANDSHAKE_NO_WAIT", obj.get("mieru_handshake").?.string);
        try std.testing.expectEqualStrings("1400", obj.get("mieru_mtu").?.string);
    }

    // 2. Simple single-binding mierus:// & mieru:// convenience URL
    {
        const uri = "mieru://alice:p%3Ass@[2607:8700::2]:28080?transport=udp&multiplexing=MIDDLE&handshake-mode=NO_WAIT#LA-Mieru";
        var res = try parseSubscription(a, uri, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        const n = res.nodes.items[0];
        try std.testing.expectEqualStrings("LA-Mieru", n.name);
        try std.testing.expectEqualStrings("2607:8700::2", n.server);
        try std.testing.expectEqual(@as(u16, 28080), n.port);
        try std.testing.expectEqualStrings("UDP", n.mieru_transport.?);
        try std.testing.expectEqualStrings("alice", n.username.?);
        try std.testing.expectEqualStrings("p:ss", n.password.?);
        try std.testing.expectEqualStrings("MULTIPLEXING_MIDDLE", n.mieru_mux.?);
        try std.testing.expectEqualStrings("HANDSHAKE_NO_WAIT", n.mieru_handshake.?);
    }

    // 3. Official mieru:// base64 protobuf export link from enfein/mieru docs
    {
        const official = "mieru://CpsBCgdkZWZhdWx0ElgKBWJhb3ppEg1tYW5saWFucGVuZmVuGkA0MGFiYWM0MGY1OWRhNTVkYWQ2YTk5ODMxYTUxMTY1MjJmYmM4MGUzODViYjFhYjE0ZGM1MmRiMzY4ZjczOGE0Gi8SCWxvY2FsaG9zdBoFCIo0EAIaDRACGgk5OTk5LTk5OTkaBQjZMhABGgUIoCYQASD4CioCCAQSB2RlZmF1bHQYnUYguAgwBTgA";
        var res = try parseSubscription(a, official, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 4), res.nodes.items.len);
        try std.testing.expectEqualStrings("localhost", res.nodes.items[0].server);
        try std.testing.expectEqual(@as(u16, 6666), res.nodes.items[0].port);
        try std.testing.expectEqualStrings("TCP", res.nodes.items[0].mieru_transport.?);
        try std.testing.expectEqualStrings("baozi", res.nodes.items[0].username.?);
        try std.testing.expectEqualStrings("manlianpenfen", res.nodes.items[0].password.?);
        try std.testing.expectEqualStrings("MULTIPLEXING_HIGH", res.nodes.items[0].mieru_mux.?);
        try std.testing.expectEqual(@as(u16, 1400), res.nodes.items[0].mieru_mtu.?);
        try std.testing.expectEqual(@as(u16, 9999), res.nodes.items[1].port);
        try std.testing.expect(res.nodes.items[1].mieru_port_range == null);
        try std.testing.expectEqual(@as(u16, 6489), res.nodes.items[2].port);
        try std.testing.expectEqualStrings("UDP", res.nodes.items[2].mieru_transport.?);
    }

    // 4. Clash / Mihomo YAML type: mieru (both single port and port-range)
    {
        const yaml =
            \\proxies:
            \\  - name: Mieru-TCP
            \\    type: mieru
            \\    server: la.example.com
            \\    port: 20123
            \\    transport: TCP
            \\    username: u1
            \\    password: p1
            \\    multiplexing: MULTIPLEXING_LOW
            \\    handshake-mode: HANDSHAKE_STANDARD
            \\    udp: true
            \\  - {name: Mieru-Range, type: mieru, server: 23.106.155.137, port-range: 20200-20210, transport: UDP, username: u2, password: p2, multiplexing: MULTIPLEXING_HIGH, handshake-mode: HANDSHAKE_NO_WAIT, mtu: 1380}
            \\
        ;
        var res = try parseSubscription(a, yaml, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 2), res.nodes.items.len);
        try std.testing.expectEqualStrings("Mieru-TCP", res.nodes.items[0].name);
        try std.testing.expectEqualStrings("la.example.com", res.nodes.items[0].server);
        try std.testing.expectEqual(@as(u16, 20123), res.nodes.items[0].port);
        try std.testing.expectEqualStrings("TCP", res.nodes.items[0].mieru_transport.?);

        try std.testing.expectEqualStrings("Mieru-Range", res.nodes.items[1].name);
        try std.testing.expectEqual(@as(u16, 20200), res.nodes.items[1].port);
        try std.testing.expectEqualStrings("20200-20210", res.nodes.items[1].mieru_port_range.?);
        try std.testing.expectEqualStrings("UDP", res.nodes.items[1].mieru_transport.?);
        try std.testing.expectEqualStrings("MULTIPLEXING_HIGH", res.nodes.items[1].mieru_mux.?);
        try std.testing.expectEqualStrings("HANDSHAKE_NO_WAIT", res.nodes.items[1].mieru_handshake.?);
        try std.testing.expectEqual(@as(u16, 1380), res.nodes.items[1].mieru_mtu.?);
    }
}

test "wireguard uri, official conf, clash yaml, and fancyss json export" {
    const a = std.testing.allocator;
    const opts = Options{
        .command = .parse_uri_lines,
        .format = .fancyss,
        .mode = "7",
        .pkg_type = "full",
    };

    // 1. wireguard:// URI with WARP base64 reserved ("CAoM" -> [8, 10, 12]), dual-stack address, psk, mtu, keepalive, dns
    {
        const uri = "wireguard://c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM%3D@162.159.192.1:2408?publickey=cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM%3D&address=172.16.0.2/32,2606:4700:110::2/128&reserved=CAoM&mtu=1280&presharedkey=cHNrMTIz&keepalive=25&dns=1.1.1.1,1.0.0.1#CF-WARP";
        var res = try parseSubscription(a, uri, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        const n = res.nodes.items[0];
        try std.testing.expectEqualStrings("wireguard", n.scheme);
        try std.testing.expectEqualStrings("CF-WARP", n.name);
        try std.testing.expectEqualStrings("162.159.192.1", n.server);
        try std.testing.expectEqual(@as(u16, 2408), n.port);
        try std.testing.expectEqualStrings("c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=", n.wg_secret_key.?);
        try std.testing.expectEqualStrings("cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=", n.wg_public_key.?);
        try std.testing.expectEqualStrings("8,10,12", n.wg_reserved.?);
        try std.testing.expectEqual(@as(u16, 1280), n.wg_mtu.?);
        try std.testing.expectEqual(@as(u32, 25), n.wg_keepalive.?);

        const rendered = (try buildFancyssNodeJsonAlloc(a, n, opts)).?;
        defer a.free(rendered);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, rendered, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqualStrings("4", obj.get("type").?.string);
        try std.testing.expectEqualStrings("wireguard", obj.get("xray_prot").?.string);
        try std.testing.expectEqualStrings("1", obj.get("xray_use_json").?.string);
        try std.testing.expectEqualStrings("162.159.192.1", obj.get("server").?.string);
        try std.testing.expectEqualStrings("2408", obj.get("port").?.string);

        const decoded_xj = try decodeBase64SmartAlloc(a, obj.get("xray_json").?.string);
        defer a.free(decoded_xj);
        var xj_parsed = try std.json.parseFromSlice(std.json.Value, a, decoded_xj, .{});
        defer xj_parsed.deinit();
        const ob = xj_parsed.value.object.get("outbounds").?.array.items[0].object;
        try std.testing.expectEqualStrings("wireguard", ob.get("protocol").?.string);
        const st = ob.get("settings").?.object;
        try std.testing.expectEqual(true, st.get("noKernelTun").?.bool);
        try std.testing.expectEqual(@as(i64, 1280), st.get("mtu").?.integer);
        try std.testing.expectEqual(@as(i64, 8), st.get("reserved").?.array.items[0].integer);
        try std.testing.expectEqual(@as(i64, 10), st.get("reserved").?.array.items[1].integer);
        try std.testing.expectEqual(@as(i64, 12), st.get("reserved").?.array.items[2].integer);
        const peer = st.get("peers").?.array.items[0].object;
        try std.testing.expectEqualStrings("162.159.192.1:2408", peer.get("endpoint").?.string);
        try std.testing.expectEqualStrings("cHNrMTIz", peer.get("preSharedKey").?.string);
        try std.testing.expectEqual(@as(i64, 25), peer.get("keepAlive").?.integer);
    }

    // 2. Official WireGuard .conf ([Interface] / [Peer])
    {
        const conf =
            \\# Name: LA-Home-WG
            \\[Interface]
            \\PrivateKey = privkey_conf_1234567890
            \\Address = 10.66.66.2/32, fd42:42:42::2/128
            \\DNS = 1.1.1.1, 8.8.8.8
            \\MTU = 1380
            \\
            \\[Peer]
            \\PublicKey = pubkey_conf_1234567890
            \\PresharedKey = psk_conf_123
            \\Endpoint = 23.106.155.137:51820
            \\AllowedIPs = 0.0.0.0/0, ::/0
            \\PersistentKeepalive = 20
            \\
        ;
        var res = try parseSubscription(a, conf, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(InputKind.wireguard_conf, res.kind);
        try std.testing.expectEqual(@as(usize, 1), res.nodes.items.len);
        const n = res.nodes.items[0];
        try std.testing.expectEqualStrings("LA-Home-WG", n.name);
        try std.testing.expectEqualStrings("23.106.155.137", n.server);
        try std.testing.expectEqual(@as(u16, 51820), n.port);
        try std.testing.expectEqualStrings("10.66.66.2/32,fd42:42:42::2/128", n.wg_address.?);
        try std.testing.expectEqualStrings("1.1.1.1,8.8.8.8", n.wg_remote_dns.?);
        try std.testing.expectEqual(@as(u16, 1380), n.wg_mtu.?);
        try std.testing.expectEqual(@as(u32, 20), n.wg_keepalive.?);
    }

    // 3. Clash / Mihomo YAML type: wireguard (both flat and nested peers)
    {
        const yaml =
            \\proxies:
            \\  - name: WG-Flat
            \\    type: wireguard
            \\    server: 23.106.155.137
            \\    port: 51820
            \\    ip: 10.66.66.2/32
            \\    ipv6: fd42:42:42::2/128
            \\    private-key: priv_flat_1
            \\    public-key: pub_flat_1
            \\    pre-shared-key: psk_flat_1
            \\    reserved: [12, 34, 56]
            \\    mtu: 1280
            \\    dns: [1.1.1.1, 1.0.0.1]
            \\    udp: true
            \\  - name: WG-Peers
            \\    type: wireguard
            \\    ip: 172.16.0.2/32
            \\    private-key: priv_peers_2
            \\    peers:
            \\      - server: 162.159.193.1
            \\        port: 2408
            \\        public-key: pub_peers_2
            \\        reserved:
            \\          - 1
            \\          - 2
            \\          - 3
            \\        allowed-ips:
            \\          - 0.0.0.0/0
            \\
        ;
        var res = try parseSubscription(a, yaml, opts);
        defer res.deinit(a);
        try std.testing.expectEqual(@as(usize, 2), res.nodes.items.len);
        try std.testing.expectEqualStrings("WG-Flat", res.nodes.items[0].name);
        try std.testing.expectEqualStrings("12,34,56", res.nodes.items[0].wg_reserved.?);
        try std.testing.expectEqualStrings("10.66.66.2/32,fd42:42:42::2/128", res.nodes.items[0].wg_address.?);
        try std.testing.expectEqualStrings("WG-Peers", res.nodes.items[1].name);
        try std.testing.expectEqualStrings("162.159.193.1", res.nodes.items[1].server);
        try std.testing.expectEqual(@as(u16, 2408), res.nodes.items[1].port);
        try std.testing.expectEqualStrings("1,2,3", res.nodes.items[1].wg_reserved.?);
    }
}
