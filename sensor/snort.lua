-- Run from repo root; SNORT_LUA_PATH points to Snort's installed defaults.
HOME_NET = os.getenv('SENTINEL_HOME_NET') or '192.168.56.0/24'
EXTERNAL_NET = 'any'
include ((os.getenv('SNORT_LUA_PATH') or '/usr/local/etc/snort') .. '/snort_defaults.lua')
stream = {}
stream_ip = {}
stream_icmp = {}
stream_tcp = {}
stream_udp = {}
http_inspect = {}
binder = {
    { when = { proto = 'tcp', ports = '80 8080', role = 'server' }, use = { type = 'http_inspect' } },
}
ips = { variables = default_variables }
alert_json = {
    file = true,
    fields = 'timestamp pkt_num proto src_addr src_port dst_addr dst_port rule action msg'
}
