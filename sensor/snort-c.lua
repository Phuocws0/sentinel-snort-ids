-- Snort 3 configuration C. Use only on the isolated, labelled lab PCAPs.
include 'sensor/snort.lua'
port_scan = {
    protos = 'tcp', scan_types = 'portscan', tcp_window = 60,
    -- One-to-one scan requires host-change count strictly below nets.
    tcp_ports = { scans = 8, rejects = 3, nets = 2, ports = 6 },
    alert_all = false,
}
ips.enable_builtin_rules = true
alert_json.fields = 'timestamp pkt_num pkt_gen proto src_addr src_port dst_addr dst_port rule action msg'
