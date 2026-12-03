"""
combined_ttp_mapper_v5.py  -  network-only TTP mapper (+ Sysmon fields on the same row for rule E)

Changes vs the original script
  * flow_Protocol numbers (6/17/1) are mapped to tcp/udp/icmp before rules run
  * e_discovery_syn_port_scan / e_discovery_network_sweep replaced by AGGREGATED scan rules
    (>=10 distinct ports on one host, or >=10 distinct internal hosts on one port, probes <=2 packets);
    backward-packet column name fixed (flow_Total Bwd packets); T1595/T1595.001 removed
  * e_cnc_internal_nonstandard_port_repeated (T1571): internal->internal, unusual port (<49152, not an
    infrastructure port), NO app-protocol identified by Suricata, seen >=3 times for the host pair
  * e_cnc_nonstandard_port_outbound (T1571): internal -> public IP on a non-standard port
  * e_cnc_tls_no_sni_public (T1071.001;T1573): TLS to a public IP without SNI
  * e_lm_smb_session_internal (T1021.002) / e_lm_smb_file_transfer_internal (T1570;T1021.002)
  * proxy_ua_downloader_generic (T1105), proxy_ip_lookup_service (T1016.001)
  v4 additions
  * A e_cnc_internal_tls_nonstandard_port (T1571;T1573): TLS on a non-standard port to an internal host, host pair repeats >=3
  * B e_cnc_protocol_port_mismatch (T1571): TLS on port 80 or HTTP on port 443
  * C e_cnc_tls_no_sni_internal_repeated (T1071.001;T1573): TLS without SNI to an internal host on 443/80, repeats >=3
  * D e_cnc_rare_name_repeated_malicious (T1071.001): non-Microsoft SNI/Host seen >=10 times from one host;
        fires ONLY on rows labelled malicious (never on unresolved)
  * E e_cnc_sysmon_http_post_malware_process (T1071.001): uses Sysmon fields of the SAME row - Event 3 initiated by the
        malware process, outbound HTTP POST to a non-Microsoft host/URL/user-agent; malicious rows only
  * dns_repeated_rare_domain exists but is NOT registered (repeated lookups do not prove DNS C2)
  v5 corrections (found by audit after comparing with AI mapping)
  * BUG FIXED: e_cnc_internal_nonstandard_port_repeated counted BOTH ports of a flow, so a repeating CLIENT source port
    (e.g. 1583-1638 -> 443) was treated as a service port (131 false positives in lummastealer). A trigger port must now
    have >=2 distinct peer ports (a server port is hit from many client ports) and the other port must not be well-known.
  * Repeat thresholds now count DISTINCT FLOWS (flow_Flow ID), not rows (a flow often spans 2+ rows).
  * Ports 8000 and 3544 added to the infrastructure lists: 8000 = Velociraptor frontend (SNI "VelociraptorServer"; all 414
    port-8000 rows are unresolved with no process link and appear in all 15 files); 3544/UDP = Teredo tunnelling.
  * Rules A, C, e_cnc_nonstandard_port_outbound and e_cnc_tls_no_sni_public ignore reply-direction rows (source port is a
    well-known service port).
  * e_lm_smb_session_internal, e_lm_smb_file_transfer_internal and proxy_ua_empty fire only on malicious rows that are
    process-linked by Sysmon (match_side = both): internal SMB and an empty User-Agent are not anomalous by themselves.
  * "No SNI" rules (e_cnc_tls_no_sni_public, C) now require that the SNI column exists AND a TLS ClientHello was parsed
    (JA3 recorded). Before, an empty SNI caused by a missing handshake counted as evidence (sliver 64 rows, trickbot 24 rows).
  * e_cnc_nonstandard_port_outbound and e_cnc_telnet_accepted now require the destination to have answered
    (>=1 backward packet): an unanswered SYN to an odd port is not command-and-control evidence (xworm :777, 8 rows).
  * Batch 3 audit: e_cnc_internal_nonstandard_port_repeated and rule A now fire on MALICIOUS rows only. Every false positive found
    so far for these two rules (port 8000, client ports, cobaltstrike 8090/2525/1963) was on an unresolved row; their true
    positives (wmrat 44908, njrat 6606/7707/8808/8080) are all malicious rows.
  * Counter-evidence: if the labeller tied the same host pair + port (or the same host + name) to an UNRELATED process
    (benign + Sysmon process link, e.g. rems.exe -> port 8090, MSBuild.exe -> port 1963), rules A, internal-nonstandard and D
    do not tag it - the port/name is not specific to the malware.
  * et_net_dns_low_reputation_etld is DISABLED (not registered): it tagged 589 cobaltstrike DNS lookups of *.duckdns.org as
    T1071.004. A lookup alone is not DNS C2 (same decision as dns_repeated_rare_domain).
  * Analyst label overrides (label_overrides.csv next to the script): the cobaltstrike capture contains a second execution chain
    (Documento_digital*.scr -> rems.exe / MSBuild.exe) that the labeller did not include in the malware lineage. The 3 host/port
    entries mark its unresolved flows as malicious FOR TAGGING ONLY; the labeller's column is not changed and tagged rows get the
    status analyst_override_malicious_technique_tagged. Delete the file (or re-run the labeller with the second root hash) to remove it.
    Overrides can also name BENIGN rows (from_label = benign) together with image_contains, so only rows whose Sysmon process is the
    named binary are affected: rems.exe -> 192.169.34.199:8090 and MSBuild.exe -> :1963 (797 rows the labeller marked benign).
  * NEW e_ingress_http_binary_from_script (T1105): GET answered 200 with a binary body >=50 KB from a script endpoint
    (.php/.asp/.aspx/.jsp/.cgi) on a non-Microsoft host. Added after the AI comparison found 8 dcrat rows
    (a1158594.xsph.ru/497e8ed4.php?..., 188,340 bytes octet-stream) that no rule covered. Runs on malicious AND unresolved rows
    (unresolved hits are marked unconfirmed). Zero hits on the other 22 malware.
  * Run section wrapped in  if __name__ == "__main__"  so the functions can be unit-tested (test_ttp_mapper.py).
Usage:  python combined_ttp_mapper_v5.py [batch1|batch2|all]   (default all). Edit the BATCHES table for your paths.
"""

#!/usr/bin/env python3
import argparse, csv, re, ipaddress
from collections import defaultdict

csv.field_size_limit(10_000_000)

PROTO_MAP = {"6":"tcp","17":"udp","1":"icmp","58":"icmp"}
STANDARD_PORTS = {21,22,25,53,80,110,123,143,443,465,587,993,995}

def norm(v): return (v or "").strip()
def norm_lower(v): return (v or "").strip().lower()

def has_http_event(row):
    return bool((row.get("suri_http_http_url") or "").strip() or
                (row.get("suri_http_http_hostname") or "").strip())

_RESERVED_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8","172.16.0.0/12","192.168.0.0/16",
    "192.169.0.0/16",  # Lab-specific internal subnet (192.169.34.0/24)
    "127.0.0.0/8",
    "169.254.0.0/16","100.64.0.0/10","192.0.0.0/24","192.0.2.0/24",
    "192.88.99.0/24","192.175.48.0/24","198.18.0.0/15","198.51.100.0/24",
    "203.0.113.0/24","224.0.0.0/4","240.0.0.0/4",
)]
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16",
    "192.169.0.0/16")]  # Lab-specific internal subnet (192.169.34.0/24)

def _ip_in(ip_str, networks):
    try: ip = ipaddress.ip_address((ip_str or "").strip())
    except ValueError: return False
    return any(ip in n for n in networks)

def is_private_ip(ip_str): return _ip_in(ip_str, _PRIVATE_NETS)
def is_reserved_or_private_ip(ip_str): return _ip_in(ip_str, _RESERVED_NETS) or _ip_in(ip_str, _PRIVATE_NETS)

def r_net_dns_mal_cobaltstrike(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    return q.startswith("aaa.stage.") or q.startswith("post.1") or ".stage.123456." in q

def r_net_dns_pua_cryptocoin_mining_xmr(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    pools = ["pool.minexmr.com","fr.minexmr.com","de.minexmr.com","sg.minexmr.com","ca.minexmr.com",
             "us-west.minexmr.com","pool.supportxmr.com","mine.c3pool.com","xmr-eu1.nanopool.org",
             "xmr-eu2.nanopool.org","xmr-us-east1.nanopool.org","xmr-us-west1.nanopool.org",
             "xmr-asia1.nanopool.org","xmr-jp1.nanopool.org","xmr-au1.nanopool.org","xmr.2miners.com",
             "xmr.hashcity.org","xmr.f2pool.com","xmrpool.eu","pool.hashvault.pro"]
    return any(p in q for p in pools)

def r_net_dns_susp_b64_queries(row):
    return "==." in norm_lower(row.get("suri_dns_dns_rrname"))

def r_net_dns_susp_telegram_api(row):
    return norm_lower(row.get("suri_dns_dns_rrname")) == "api.telegram.org"

def r_net_dns_wannacry_killswitch_domain(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    return q in ["ifferfsodp9ifjaposdfjhgosurijfaewrwergwea.com","iuqssfsodp9ifjaposdfjhgosurijfaewrwergwea.com"]

def r_zeek_dns_kerberos_coercion(row):
    q = row.get("suri_dns_dns_rrname") or ""
    return "UWhRCA" in q and "BAAAA" in q

def r_zeek_dns_nkn(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    return "seed" in q and ".nkn.org" in q

def r_zeek_dns_torproxy(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    suffixes = [".hiddenservice.net",".onion.ca",".onion.cab",".onion.casa",".onion.city",
                ".onion.direct",".onion.dog",".onion.glass",".onion.gq",".onion.guide",
                ".onion.in.net",".onion.ink",".onion.it",".onion.link",".onion.lt",
                ".onion.lu",".onion.ly",".onion.mn",".onion.network",".onion.nu",
                ".onion.pet",".onion.plus",".onion.pt",".onion.pw",".onion.rip",
                ".onion.sh",".onion.si",".onion.to",".onion.top",".onion.ws",".onion",
                ".s1.tor-gateways.de",".s2.tor-gateways.de",".s3.tor-gateways.de",
                ".s4.tor-gateways.de",".s5.tor-gateways.de",".t2w.pw",".tor2web.ae.org",
                ".tor2web.blutmagie.de",".tor2web.com",".tor2web.fi",".tor2web.io",
                ".tor2web.org",".tor2web.xyz",".torlink.co"]
    return any(q.endswith(s) for s in suffixes)

def r_proxy_hktl_baby_shark(row):
    uri = row.get("suri_http_http_url") or ""
    return "momyshark?key=" in uri

def r_proxy_pwndrop(row):
    return "/pwndrop/" in (row.get("suri_http_http_url") or "")

def r_proxy_raw_paste_service_access(row):
    uri = norm_lower(row.get("suri_http_http_url"))
    patterns = [".paste.ee/r/",".pastebin.com/raw/",".hastebin.com/raw/","pastetext.net/","pastebin.pl/","paste.ee/"]
    return any(p in uri for p in patterns)

def r_proxy_susp_ipfs_cred_harvest(row):
    uri = row.get("suri_http_http_url") or ""
    return bool(re.search(r"(?i)(ipfs\.io/|ipfs\.io\s).+\..+@.+\.[a-z]+", uri))

def r_proxy_ua_apt(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    apt_uas = ["SJZJ (compatible; MSIE 6.0; Win32)","webclient","Netscape",
               "Mozilla/4.0 (compatible; MSI 6.0;","Mozilla/5.0 (Windows NT 6.; WOW64; rv:20.0) Gecko/20100101 Firefox/20.0",
               "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:28.0) Gecko/20100101 Firefox/28.0"]
    return any(u in ua for u in apt_uas)

def r_proxy_ua_base64_encoded(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    return any(ua.startswith(p) for p in ["Q2hyb21l","QXBwbGVXZWJLaX","RGFsdmlr","TW96aWxsY"])

def r_proxy_ua_bitsadmin_susp_ip(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    host = row.get("suri_http_http_hostname") or ""
    return ua.startswith("Microsoft BITS/") and bool(host) and host.strip()[-1:].isdigit()

def r_proxy_ua_cryptominer(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    return ua.startswith("XMRig ") or ua.startswith("ccminer")

def r_proxy_ua_empty(row):
    ua = row.get("suri_http_http_http_user_agent")
    return has_http_event(row) and ua is not None and ua.strip() == "" and _proc_linked_malicious(row)

def r_proxy_ua_frameworks(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    exact = ["Mozilla/4.0 (compatible; Metasploit RSPEC)","Mozilla/4.0 (compatible; MSIE 6.1; Windows NT)",
             "Sametime Community Agent","X-FORWARDED-FOR","DotDotPwn v2.1","SIPDROID",
             "Mozilla/5.0 (Windows NT 10.0; Win32; x32; rv:60.0)"]
    return any(ua == e for e in exact) or any(c in ua.lower() for c in ["wordpress hash grabber","exploit"])

def r_proxy_ua_hacktool(row):
    ua = norm_lower(row.get("suri_http_http_http_user_agent"))
    substrings = ["(hydra)"," arachni/"," bfac "," brutus "," cgichk ","core-project/1.0"," crimscanner/",
                  "datacha0s","dirbuster","domino hunter","dotdotpwn","fhscan core","floodgate","get-minimal",
                  "gootkit auto-rooter scanner","grendel-scan"," inspath ","internet ninja","jaascois"," zmeu ",
                  "masscan"," metis ","morfeus fucking scanner","n-stealth","nsauditor","pmafind","security scan",
                  "springenwerk","teh forest lobster","toata dragostea"," vega/","voideye","webshag","webvulnscan",
                  " whcc/"," havij","absinthe","bsqlbf","mysqloit","pangolin","sql power injector","sqlmap",
                  "sqlninja","uil2pn","ruler"]
    return any(s in ua for s in substrings)

def r_proxy_ua_malware(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    exact = ["HttpBrowser/1.0","nsis_inetc (mozilla)","RookIE/1.0","backdoorbot","Lilith-Bot/3.0","WSHRAT","BunnyStealer","BunnyLoader","AutoIt"]
    return any(ua == e for e in exact) or any(s in ua.lower() for s in ["<|>","zeroup","changhuatong","choltbagent"])

def r_proxy_ua_powershell(row):
    return " WindowsPowerShell/" in (row.get("suri_http_http_http_user_agent") or "")

def r_proxy_ua_rclone(row):
    return (row.get("suri_http_http_http_user_agent") or "").startswith("rclone/v")

def r_proxy_ua_susp_base64(row):
    return (row.get("suri_http_http_http_user_agent") or "").endswith("=")

def r_et_proxy_triangulation_c2(row):
    host = norm_lower(row.get("suri_http_http_hostname"))
    domains = ["addatamarket.net","ans7tv.net","anstv.net","backuprabbit.com","businessvideonews.com",
               "cloudsponcer.com","datamarketplace.net","growthtransport.com","mobilegamerstats.com",
               "snoweeanalytics.com","tagclick-cdn.com","topographyupdates.com","unlimitedteacup.com",
               "virtuallaughing.com","web-trackers.com"]
    return any(d in host for d in domains)

def r_et_net_dns_triangulation_c2(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    domains = ["addatamarket.net","ans7tv.net","anstv.net","backuprabbit.com","businessvideonews.com",
               "cloudsponcer.com","datamarketplace.net","growthtransport.com","mobilegamerstats.com",
               "snoweeanalytics.com","tagclick-cdn.com","topographyupdates.com","unlimitedteacup.com",
               "virtuallaughing.com","web-trackers.com"]
    return q in domains

def r_et_proxy_chafer(row):
    uri = row.get("suri_http_http_url") or ""
    return "/asp.asp?ui=" in uri

def r_et_proxy_comrat(row):
    uri = row.get("suri_http_http_url") or ""
    return "/index/index.php?h=" in uri

def r_et_net_dns_axios_npm(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    return q in ("sfrclak.com","calltan.com","callnrwise.com")

def r_et_proxy_eviltokens(row):
    uri = row.get("suri_http_http_url") or ""
    return bool(re.search(r"-[a-z0-9]{3}\.[a-z0-9-]{3,}-s-account\.workers\.dev", uri) or re.search(r"\.up\.railway\.app", uri))

def r_et_net_dns_katz_stealer(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    return any(d in q for d in ["katz-panel.com","katz-stealer.com","katzstealer.com","twist2katz.com"])

def r_et_proxy_goofy_guineapig(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    host = row.get("suri_http_http_hostname") or ""
    return (ua == "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/54.0.2840.71 Safari/537.36") and host == "static.tcplog.com"

def r_et_net_dns_low_reputation_etld(row):
    q = norm_lower(row.get("suri_dns_dns_rrname"))
    suffixes = [".duckdns.org",".top",".ddns.net",".gl.at.ply.gg",".portmap.io",".icu",
                ".zapto.org",".live",".hopto.org",".portmap.host",".sbs",".sytes.net",
                ".click",".ydns.eu",".site",".cloud",".no-ip.org",".kozow.com",".lat",".pro"]
    return any(q.endswith(s) for s in suffixes)

def r_et_proxy_apt40_dropbox(row):
    ua = row.get("suri_http_http_http_user_agent") or ""
    host = row.get("suri_http_http_hostname") or ""
    return (ua == "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/36.0.1985.143 Safari/537.36") and host == "api.dropbox.com"

def r_et_proxy_3cx_ico(row):
    uri = row.get("suri_http_http_url") or ""
    return "IconStorages/images/main/icon" in uri and ".ico" in uri

def r_et_proxy_3cx_beacon(row):
    host = norm_lower(row.get("suri_http_http_hostname"))
    domains = ["akamaicontainer.com","akamaitechcloudservices.com","azuredeploystore.com","azureonlinecloud.com",
               "azureonlinestorage.com","dunamistrd.com","glcloudservice.com","journalide.org","msedgepackageinfo.com",
               "msstorageazure.com","msstorageboxes.com","officeaddons.com","officestoragebox.com",
               "pbxcloudeservices.com","pbxphonenetwork.com","pbxsources.com","qwepoi123098.com","sbmsa.wiki",
               "sourceslabs.com","visualstudiofactory.com","zacharryblogs.com"]
    return any(d in host for d in domains)

def e_cnc_smtp_port26(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) == "26"
            and is_private_ip(row.get("flow_Src IP")) and not is_reserved_or_private_ip(row.get("flow_Dst IP")))

def e_discovery_syn_port_scan(row):
    proto = norm_lower(row.get("flow_Protocol"))
    if proto not in ("tcp","6"): return False
    if not is_private_ip(row.get("flow_Src IP")): return False
    if not norm(row.get("flow_Dst Port")): return False
    pkt_fields = ["flow_Total Fwd Packet","flow_Total Backward Packets","flow_Tot Fwd Pkts","flow_Tot Bwd Pkts"]
    total, found_any = 0, False
    for f in pkt_fields:
        v = row.get(f)
        if v not in (None,""):
            try: total += float(v); found_any = True
            except ValueError: pass
    return (total <= 2) if found_any else False

def e_discovery_network_sweep(row):
    return (is_private_ip(row.get("flow_Src IP")) and
            norm(row.get("flow_Dst Port")) in {"21","22","23","25","139","445","3389","5985","5986"})

def e_cnc_telnet_accepted(row):
    return norm(row.get("flow_Dst Port")) == "23" and _responded(row)

def e_cnc_icmp_tunneling(row):
    proto = norm_lower(row.get("flow_Protocol"))
    src, dst = row.get("flow_Src IP"), row.get("flow_Dst IP")
    if proto != "icmp" or not is_private_ip(src) or is_reserved_or_private_ip(dst): return False
    for f in ("flow_Flow Bytes/s","flow_Total Length of Fwd Packet"):
        v = row.get(f)
        if v not in (None,""):
            try: return float(v) >= 256
            except ValueError: continue
    return False

def e_cnc_rdp_from_internet(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) == "3389"
            and not is_reserved_or_private_ip(row.get("flow_Src IP")) and is_private_ip(row.get("flow_Dst IP")))

def e_ia_rpc_to_internet(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) == "135"
            and is_private_ip(row.get("flow_Src IP")) and not is_reserved_or_private_ip(row.get("flow_Dst IP")))

def e_ia_rpc_from_internet(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) == "135"
            and not is_reserved_or_private_ip(row.get("flow_Src IP")) and is_private_ip(row.get("flow_Dst IP")))

def e_ia_smb_to_internet(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) in ("139","445")
            and is_private_ip(row.get("flow_Src IP")) and not is_reserved_or_private_ip(row.get("flow_Dst IP")))

def e_ia_smb_from_internet(row):
    return (norm_lower(row.get("flow_Protocol")) == "tcp" and norm(row.get("flow_Dst Port")) in ("139","445")
            and is_private_ip(row.get("flow_Dst IP")) and not is_reserved_or_private_ip(row.get("flow_Src IP")))

def e_cnc_vnc_to_internet(row):
    proto = norm_lower(row.get("flow_Protocol"))
    try: port_ok = 5800 <= int(norm(row.get("flow_Dst Port"))) <= 5810
    except ValueError: port_ok = False
    return proto == "tcp" and port_ok and is_private_ip(row.get("flow_Src IP")) and not is_reserved_or_private_ip(row.get("flow_Dst IP"))

def e_cnc_vnc_from_internet(row):
    proto = norm_lower(row.get("flow_Protocol"))
    try: port_ok = 5800 <= int(norm(row.get("flow_Dst Port"))) <= 5810
    except ValueError: port_ok = False
    return proto == "tcp" and port_ok and not is_reserved_or_private_ip(row.get("flow_Src IP")) and is_private_ip(row.get("flow_Dst IP"))

def e_cnc_rar_ps1_download(row):
    if not has_http_event(row): return False
    uri = norm_lower(row.get("suri_http_http_url"))
    return (uri.endswith(".ps1") or uri.endswith(".rar") or ".ps1" in uri or ".rar" in uri) and \
           is_private_ip(row.get("flow_Src IP")) and not is_reserved_or_private_ip(row.get("flow_Dst IP"))

def e_persistence_sql_injection(row):
    if not has_http_event(row): return False
    uri = norm_lower(row.get("suri_http_http_url"))
    ua = norm_lower(row.get("suri_http_http_http_user_agent"))
    if any(s in ua for s in ["nessus","qualys","acunetix","tenable","rapid7","insightvm"]): return False
    patterns = ["union%20select","union select","or%201%3d1","' or '1'='1","xp_cmdshell","sleep(",
                "benchmark(","information_schema","waitfor%20delay","load_file(","into outfile"]
    return any(p in uri for p in patterns)

def e_discovery_icmp_timestamp(row):
    proto = norm_lower(row.get("flow_Protocol"))
    dst, src = row.get("flow_Dst IP"), row.get("flow_Src IP")
    return proto == "icmp" and is_private_ip(dst) and not is_reserved_or_private_ip(src)

# ---------------- NEW network rules (v2) ----------------
def e_cnc_nonstandard_port_outbound(row):
    # internal host -> public IP on a port that is not a common application port
    if norm_lower(row.get("flow_Protocol")) not in ("tcp","udp"): return False
    if not is_private_ip(row.get("flow_Src IP")) or not _client_side(row): return False
    if is_reserved_or_private_ip(row.get("flow_Dst IP")): return False
    try: p = int(norm(row.get("flow_Dst Port")))
    except ValueError: return False
    return p > 0 and p not in STANDARD_PORTS and _responded(row)

def e_cnc_tls_no_sni_public(row):
    # TLS session to a public IP where the client sent no SNI (normal browsers/Windows services do)
    return (norm_lower(row.get("flow_Protocol")) == "tcp"
            and norm_lower(row.get("suri_flow_app_proto")) == "tls"
            and not norm(row.get("suri_tls_tls_sni")) and _sni_observable(row) and _responded(row)
            and is_private_ip(row.get("flow_Src IP")) and _client_side(row)
            and not is_reserved_or_private_ip(row.get("flow_Dst IP")))

def e_lm_smb_session_internal(row):
    # internal -> internal SMB where Suricata parsed a real SMB session (not just a SYN probe)
    return (norm_lower(row.get("flow_Protocol")) == "tcp"
            and norm(row.get("flow_Dst Port")) == "445"
            and norm_lower(row.get("suri_flow_app_proto")) == "smb"
            and is_private_ip(row.get("flow_Src IP")) and is_private_ip(row.get("flow_Dst IP"))
            and _proc_linked_malicious(row))

def e_lm_smb_file_transfer_internal(row):
    # internal -> internal SMB flow with a file object seen by Suricata
    return (norm_lower(row.get("flow_Protocol")) == "tcp"
            and norm(row.get("flow_Dst Port")) == "445"
            and bool(norm(row.get("suri_fileinfo_fileinfo_filename"))) and _proc_linked_malicious(row)
            and is_private_ip(row.get("flow_Src IP")) and is_private_ip(row.get("flow_Dst IP")))

IP_LOOKUP_HOSTS = {"icanhazip.com","ifconfig.me","api.ipify.org","ipinfo.io","checkip.amazonaws.com",
                   "ip-api.com","ipecho.net","myexternalip.com","wtfismyip.com","ident.me"}

def r_proxy_ua_downloader_generic(row):
    return norm_lower(row.get("suri_http_http_http_user_agent")) == "downloader"

def r_proxy_ip_lookup_service(row):
    return norm_lower(row.get("suri_http_http_hostname")) in IP_LOOKUP_HOSTS

# ================= v3: context-aware rules =================
from collections import Counter, defaultdict
CTX = {"rep": defaultdict(set), "peers": defaultdict(set), "dns": Counter(), "ports": defaultdict(set), "sweep": defaultdict(set), "names": defaultdict(set), "benign_ports": set(), "benign_names": set()}
INFRA_PORTS = {53,67,68,80,88,123,135,137,138,139,389,443,445,464,636,1900,3268,3269,3389,5353,5355,5985,5986,8000,3544}  # 8000 Velociraptor, 3544 Teredo
DNS_ALLOW_SUFFIX = (".microsoft.com",".windowsupdate.com",".windows.com",".live.com",".live.net",".msn.com",
    ".msftconnecttest.com",".microsoftonline.com",".msedge.net",".bing.com",".lencr.org",".digicert.com",
    ".local",".lab",".arpa")

def _int(v):
    try: return int(float(norm(v)))
    except Exception: return None

def service_port(row):
    """Port of the service, whichever direction the flow was recorded (handles reply-direction rows)."""
    sp, dp = _int(row.get("flow_Src Port")), _int(row.get("flow_Dst Port"))
    if dp is None: return None
    if sp is not None and dp >= 32768 and sp < 32768: return sp
    return dp

def total_pkts(row):
    t, found = 0.0, False
    for c in ("flow_Total Fwd Packet","flow_Total Bwd packets"):   # real column names in the data
        v = norm(row.get(c))
        if v:
            try: t += float(v); found = True
            except ValueError: pass
    return t if found else None

def _dns_name(row):
    return norm_lower(row.get("suri_dns_dns_rrname")).split("||")[0].strip().rstrip(".")

def _fid(row):
    """identifier of the flow a row belongs to (several rows can describe one flow)"""
    f = norm(row.get("flow_Flow ID"))
    return f if f else norm(row.get("community_id")) + "|" + norm(row.get("flow_Src Port")) + "|" + norm(row.get("flow_Timestamp"))

def _client_side(row):
    """False when the source port is a well-known service port, i.e. the row is the server's reply direction"""
    sp = _int(row.get("flow_Src Port"))
    return sp is None or (sp >= 1024 and sp not in INFRA_PORTS)

def _client_hello_seen(row):
    """A TLS ClientHello was actually parsed (JA3 recorded). Without it an empty SNI is just missing data."""
    return bool(norm(row.get("suri_tls_tls_ja3")) or norm(row.get("suri_alert_tls_ja3")))

def _sni_observable(row):
    """'No SNI' is evidence only if the file has an SNI column AND a ClientHello was parsed for this row."""
    return "suri_tls_tls_sni" in row and _client_hello_seen(row)

def _responded(row):
    """The destination answered (>=1 backward packet): a real session, not an unanswered connection attempt."""
    try: return float(norm(row.get("flow_Total Bwd packets")) or 0) >= 1
    except ValueError: return False

def _proc_linked_malicious(row):
    return norm_lower(row.get("process_lineage_label")) == "malicious" and norm_lower(row.get("match_side")) == "both"

def build_context(rows):
    CTX["rep"].clear(); CTX["peers"].clear(); CTX["dns"].clear(); CTX["ports"].clear(); CTX["sweep"].clear(); CTX["names"].clear()
    CTX["benign_ports"].clear(); CTX["benign_names"].clear()
    # counter-evidence: rows the labeller tied to an UNRELATED process (benign + Sysmon process link) show that the
    # same host pair/port, or the same host/name, is used by normal software and is therefore not specific to malware
    for r in rows:
        if r.get("process_lineage_label") == "benign" and r.get("match_side") == "both":
            src, dst = norm(r.get("flow_Src IP")), norm(r.get("flow_Dst IP"))
            if src and dst:
                pair = frozenset((src, dst))
                for p in (_int(r.get("flow_Src Port")), _int(r.get("flow_Dst Port"))):
                    if p: CTX["benign_ports"].add((pair, p))
                nm = _web_name(r)
                if nm: CTX["benign_names"].add((src, nm))
    for r in rows:
        if r.get("process_lineage_label") not in ("malicious","unresolved"): continue
        proto = PROTO_MAP.get(norm(r.get("flow_Protocol")), norm_lower(r.get("flow_Protocol")))
        src, dst = norm(r.get("flow_Src IP")), norm(r.get("flow_Dst IP"))
        sp = service_port(r)
        if proto in ("tcp","udp"):
            pair = frozenset((src,dst))
            sp0, dp0 = _int(r.get("flow_Src Port")), _int(r.get("flow_Dst Port"))
            for p, o in ((sp0, dp0), (dp0, sp0)):
                if p:
                    CTX["rep"][(pair,p)].add(_fid(r))          # distinct flows, not rows
                    if o: CTX["peers"][(pair,p)].add(o)        # distinct peer ports
        n = _dns_name(r)
        if n: CTX["dns"][n] += 1
        nm = _web_name(r)
        if nm: CTX["names"][(src, nm)].add(_fid(r))
        tp, srcp = total_pkts(r), _int(r.get("flow_Src Port"))
        if proto == "tcp" and tp is not None and tp <= 2 and (srcp is None or srcp >= 1024) and is_private_ip(src):
            if sp: CTX["ports"][(src,dst)].add(sp)
            if sp and is_private_ip(dst): CTX["sweep"][(src,sp)].add(dst)

def e_cnc_internal_nonstandard_port_repeated(row):
    # internal -> internal, unusual service port, Suricata identified no app protocol, seen >=3 times
    if norm_lower(row.get("flow_Protocol")) not in ("tcp","udp"): return False
    src, dst = norm(row.get("flow_Src IP")), norm(row.get("flow_Dst IP"))
    if not (is_private_ip(src) and is_private_ip(dst)): return False
    if norm_lower(row.get("process_lineage_label")) != "malicious": return False   # malicious rows only
    if norm(row.get("suri_flow_app_proto")): return False
    pair = frozenset((src,dst))
    sp0, dp0 = _int(row.get("flow_Src Port")), _int(row.get("flow_Dst Port"))
    for p, o in ((sp0, dp0), (dp0, sp0)):
        if p and (pair, p) in CTX["benign_ports"]: continue      # port is also used by an unrelated (benign) process
        # p is the service port: repeated in >=3 distinct flows AND reached from >=2 different peer ports
        # (a repeating CLIENT port always talks to the same server port), and the other side is not well-known
        if (p and p not in INFRA_PORTS and p < 49152 and o is not None and o >= 1024 and o not in INFRA_PORTS
                and len(CTX["rep"].get((pair,p), ())) >= 3 and len(CTX["peers"].get((pair,p), ())) >= 2):
            return True
    return False

def e_discovery_port_scan_aggregated(row):
    # one source, one destination, >=10 distinct ports, each probe <=2 packets total
    if norm_lower(row.get("flow_Protocol")) != "tcp": return False
    src, dst = norm(row.get("flow_Src IP")), norm(row.get("flow_Dst IP"))
    tp = total_pkts(row)
    return tp is not None and tp <= 2 and len(CTX["ports"].get((src,dst), ())) >= 10

def e_discovery_host_sweep_aggregated(row):
    # one source, same port, >=10 distinct internal destinations, each probe <=2 packets total
    if norm_lower(row.get("flow_Protocol")) != "tcp": return False
    src = norm(row.get("flow_Src IP")); sp = service_port(row); tp = total_pkts(row)
    return tp is not None and tp <= 2 and sp is not None and len(CTX["sweep"].get((src,sp), ())) >= 10

def dns_repeated_rare_domain(row):
    n = _dns_name(row)
    if not n or any(("."+n).endswith(sfx) for sfx in DNS_ALLOW_SUFFIX): return False
    return CTX["dns"].get(n, 0) >= 10


# ---------------- v4 rules A-E ----------------
import re as _re
MS_NAME = _re.compile(r"microsoft|windowsupdate|msftconnect|msftncsi|msn\.com|digicert|lencr|apt\.local|wpad|bing\.com|windows\.com|live\.com|msedge|oneocsp|office|azure|windows\.net|gstatic|google|skype", _re.I)
STD_PORTS = {53,80,443,445,135,139,389,88,123,3389,5985,137,138,5355,5353,1900,67,68,8000,3544}

def _web_name(row):
    return (norm(row.get("suri_tls_tls_sni")) or norm(row.get("suri_http_http_hostname"))).lower()

def _pair(row): return frozenset((norm(row.get("flow_Src IP")), norm(row.get("flow_Dst IP"))))

def e_cnc_internal_tls_nonstandard_port(row):   # A
    if norm_lower(row.get("flow_Protocol")) != "tcp" or norm_lower(row.get("suri_flow_app_proto")) != "tls": return False
    dp = _int(row.get("flow_Dst Port"))
    if dp is None or dp in STD_PORTS or not is_private_ip(row.get("flow_Dst IP")): return False
    if not _client_side(row): return False
    if norm_lower(row.get("process_lineage_label")) != "malicious": return False   # malicious rows only
    if (_pair(row), dp) in CTX["benign_ports"]: return False                       # port also used by an unrelated process
    return len(CTX["rep"].get((_pair(row), dp), ())) >= 3

def e_cnc_protocol_port_mismatch(row):          # B
    if norm_lower(row.get("flow_Protocol")) != "tcp": return False
    app, dp = norm_lower(row.get("suri_flow_app_proto")), norm(row.get("flow_Dst Port"))
    return (app == "tls" and dp == "80") or (app == "http" and dp == "443")

def e_cnc_tls_no_sni_internal_repeated(row):    # C
    dp = norm(row.get("flow_Dst Port"))
    if norm_lower(row.get("flow_Protocol")) != "tcp" or norm_lower(row.get("suri_flow_app_proto")) != "tls": return False
    if norm(row.get("suri_tls_tls_sni")) or dp not in ("443","80") or not is_private_ip(row.get("flow_Dst IP")): return False
    if not _client_side(row) or not _sni_observable(row): return False
    return len(CTX["rep"].get((_pair(row), int(dp)), ())) >= 3

def e_cnc_rare_name_repeated_malicious(row):    # D (malicious rows only)
    if norm_lower(row.get("process_lineage_label")) != "malicious": return False
    nm = _web_name(row)
    if not nm or MS_NAME.search(nm): return False
    if (norm(row.get("flow_Src IP")), nm) in CTX["benign_names"]: return False     # name also requested by an unrelated process
    return len(CTX["names"].get((norm(row.get("flow_Src IP")), nm), ())) >= 10

def e_cnc_sysmon_http_post_malware_process(row):  # E (same-row Sysmon evidence)
    if norm_lower(row.get("process_lineage_label")) != "malicious": return False
    if norm(row.get("sysmon_event_id")) != "3" or norm_lower(row.get("sysmon_initiated")) != "true": return False
    if norm_lower(row.get("suri_flow_app_proto")) != "http" or norm(row.get("suri_http_http_http_method")).upper() != "POST": return False
    blob = " ".join(norm(row.get(c)) for c in ("suri_http_http_http_user_agent","suri_http_http_url","suri_http_http_hostname"))
    return not MS_NAME.search(blob)


BINARY_CONTENT = _re.compile(r"octet-stream|x-msdownload|x-dosexec|x-executable|portable-executable|x-msdos-program|zip|x-rar|x-7z|java-archive", _re.I)
SCRIPT_ENDPOINT = _re.compile(r"\.(php|asp|aspx|jsp|cgi)(\?|$)", _re.I)

def e_ingress_http_binary_from_script(row):
    """T1105 (batch 3, dcrat): an HTTP GET answered 200 with a binary body of >=50 KB, served by a script endpoint
    (.php/.asp/.aspx/.jsp/.cgi, usually with a long parameter string) on a host that is not Microsoft/Windows infrastructure.
    Needs the method, status, content type and a size to be present - an empty field is missing data, not evidence.
    Static file downloads (/setup.exe) and plain '/download' pages are NOT covered, to avoid tagging legitimate installers."""
    method = (norm(row.get("suri_fileinfo_http_http_method")) or norm(row.get("suri_http_http_http_method"))).upper()
    status = norm(row.get("suri_fileinfo_http_status")) or norm(row.get("suri_http_http_status"))
    ctype  = (norm(row.get("suri_fileinfo_http_http_content_type")) or norm(row.get("suri_http_http_http_content_type")))
    url    = norm(row.get("suri_fileinfo_http_url")) or norm(row.get("suri_http_http_url"))
    host   = (norm(row.get("suri_fileinfo_http_hostname")) or norm(row.get("suri_http_http_hostname"))).lower()
    sizes = []
    for c in ("suri_fileinfo_fileinfo_size", "suri_fileinfo_http_length"):
        try: sizes.append(float(norm(row.get(c)) or 0))
        except ValueError: pass
    if not (method and status and ctype and url and host and sizes): return False
    return (method == "GET" and status in ("200", "206") and bool(BINARY_CONTENT.search(ctype))
            and max(sizes) >= 50000 and bool(SCRIPT_ENDPOINT.search(url.split("#")[0])) and not MS_NAME.search(host))


SIGMA_RULES = [
    ("net_dns_mal_cobaltstrike","T1071.004","family_specific",r_net_dns_mal_cobaltstrike),
    ("net_dns_pua_cryptocoin_mining_xmr","T1496;T1567","generic",r_net_dns_pua_cryptocoin_mining_xmr),
    ("net_dns_susp_b64_queries","T1048.003;T1071.004","generic",r_net_dns_susp_b64_queries),
    ("net_dns_susp_telegram_api","T1102.002","generic",r_net_dns_susp_telegram_api),
    ("net_dns_wannacry_killswitch_domain","T1071.001","family_specific",r_net_dns_wannacry_killswitch_domain),
    ("zeek_dns_kerberos_coercion","T1557.001;T1187","generic",r_zeek_dns_kerberos_coercion),
    ("zeek_dns_nkn","T1071","generic",r_zeek_dns_nkn),
    ("zeek_dns_torproxy","T1048","generic",r_zeek_dns_torproxy),
    ("proxy_hktl_baby_shark","T1071.001","family_specific",r_proxy_hktl_baby_shark),
    ("proxy_pwndrop","T1071.001;T1102.001;T1102.003","family_specific",r_proxy_pwndrop),
    ("proxy_raw_paste_service_access","T1071.001;T1102.001;T1102.003","generic",r_proxy_raw_paste_service_access),
    ("proxy_susp_ipfs_cred_harvest","T1056","generic",r_proxy_susp_ipfs_cred_harvest),
    ("proxy_ua_apt","T1071.001","family_specific",r_proxy_ua_apt),
    ("proxy_ua_base64_encoded","T1071.001","generic",r_proxy_ua_base64_encoded),
    ("proxy_ua_bitsadmin_susp_ip","T1071.001;T1197","generic",r_proxy_ua_bitsadmin_susp_ip),
    ("proxy_ua_cryptominer","T1071.001","generic",r_proxy_ua_cryptominer),
    ("proxy_ua_empty","T1071.001","generic",r_proxy_ua_empty),
    ("proxy_ua_frameworks","T1071.001","family_specific",r_proxy_ua_frameworks),
    ("proxy_ua_hacktool","T1190;T1110","generic",r_proxy_ua_hacktool),
    ("proxy_ua_malware","T1071.001","family_specific",r_proxy_ua_malware),
    ("proxy_ua_powershell","T1071.001","generic",r_proxy_ua_powershell),
    ("proxy_ua_rclone","T1567.002","family_specific",r_proxy_ua_rclone),
    ("proxy_ua_susp_base64","T1071.001","generic",r_proxy_ua_susp_base64),
    ("et_proxy_triangulation_c2","T1071","family_specific",r_et_proxy_triangulation_c2),
    ("et_net_dns_triangulation_c2","T1071","family_specific",r_et_net_dns_triangulation_c2),
    ("et_proxy_chafer","T1071.001","family_specific",r_et_proxy_chafer),
    ("et_proxy_comrat","T1071.001","family_specific",r_et_proxy_comrat),
    ("et_net_dns_axios_npm","T1071.001;T1568","family_specific",r_et_net_dns_axios_npm),
    ("et_proxy_eviltokens","T1566.002","family_specific",r_et_proxy_eviltokens),
    ("et_net_dns_katz_stealer","T1071.004","family_specific",r_et_net_dns_katz_stealer),
    ("et_proxy_goofy_guineapig","T1071","family_specific",r_et_proxy_goofy_guineapig),
    # DISABLED (batch 3): ("et_net_dns_low_reputation_etld","T1071.004","generic",r_et_net_dns_low_reputation_etld),
    ("et_proxy_apt40_dropbox","T1071.001;T1567.002","family_specific",r_et_proxy_apt40_dropbox),
    ("et_proxy_3cx_ico","T1071","family_specific",r_et_proxy_3cx_ico),
    ("et_proxy_3cx_beacon","T1071","family_specific",r_et_proxy_3cx_beacon),
    ("proxy_ua_downloader_generic","T1105","generic",r_proxy_ua_downloader_generic),
    ("proxy_ip_lookup_service","T1016.001","generic",r_proxy_ip_lookup_service),
]

ELASTIC_RULES = [
    ("e_cnc_smtp_port26","T1071;T1071.003;T1571;T1048","generic",e_cnc_smtp_port26),
    ("e_discovery_port_scan_aggregated","T1046","generic",e_discovery_port_scan_aggregated),
    ("e_discovery_host_sweep_aggregated","T1018;T1046","generic",e_discovery_host_sweep_aggregated),
    ("e_cnc_internal_nonstandard_port_repeated","T1571","generic",e_cnc_internal_nonstandard_port_repeated),
    ("e_cnc_telnet_accepted","T1071;T1021;T1133;T1190","generic",e_cnc_telnet_accepted),
    ("e_cnc_icmp_tunneling","T1095;T1572","generic",e_cnc_icmp_tunneling),
    ("e_cnc_rdp_from_internet","T1021;T1021.001;T1133;T1190","generic",e_cnc_rdp_from_internet),
    ("e_ia_rpc_to_internet","T1190;T1021;T1021.003","generic",e_ia_rpc_to_internet),
    ("e_ia_rpc_from_internet","T1133;T1190","generic",e_ia_rpc_from_internet),
    ("e_ia_smb_to_internet","T1190;T1048","generic",e_ia_smb_to_internet),
    ("e_ia_smb_from_internet","T1133;T1190","generic",e_ia_smb_from_internet),
    ("e_cnc_vnc_to_internet","T1219;T1021;T1021.005","generic",e_cnc_vnc_to_internet),
    ("e_cnc_vnc_from_internet","T1219;T1133;T1190","generic",e_cnc_vnc_from_internet),
    ("e_cnc_rar_ps1_download","T1105","generic",e_cnc_rar_ps1_download),
    ("e_persistence_sql_injection","T1505;T1059;T1059.004;T1071;T1190","generic",e_persistence_sql_injection),
    ("e_discovery_icmp_timestamp","T1018","generic",e_discovery_icmp_timestamp),
    ("e_cnc_nonstandard_port_outbound","T1571","generic",e_cnc_nonstandard_port_outbound),
    ("e_cnc_tls_no_sni_public","T1071.001;T1573","generic",e_cnc_tls_no_sni_public),
    ("e_lm_smb_session_internal","T1021.002","generic",e_lm_smb_session_internal),
    ("e_lm_smb_file_transfer_internal","T1570;T1021.002","generic",e_lm_smb_file_transfer_internal),
    ("e_cnc_internal_tls_nonstandard_port","T1571;T1573","generic",e_cnc_internal_tls_nonstandard_port),
    ("e_cnc_protocol_port_mismatch","T1571","generic",e_cnc_protocol_port_mismatch),
    ("e_cnc_tls_no_sni_internal_repeated","T1071.001;T1573","generic",e_cnc_tls_no_sni_internal_repeated),
    ("e_cnc_rare_name_repeated_malicious","T1071.001","generic",e_cnc_rare_name_repeated_malicious),
    ("e_cnc_sysmon_http_post_malware_process","T1071.001","generic",e_cnc_sysmon_http_post_malware_process),
    ("e_ingress_http_binary_from_script","T1105","generic",e_ingress_http_binary_from_script),
]

def tag_sigma(row):
    http_pfx = ("proxy_","et_proxy_")
    row_has_http = has_http_event(row)
    ids, techs, types = [], [], set()
    for rule_id, t, rtype, func in SIGMA_RULES:
        if rule_id.startswith(http_pfx) and not row_has_http: continue
        try:
            if func(row): ids.append(rule_id); techs.extend(t.split(";")); types.add(rtype)
        except: pass
    return ids, sorted(set(techs)), types

def tag_elastic(row):
    ids, techs, types = [], [], set()
    for rule_id, t, rtype, func in ELASTIC_RULES:
        try:
            if func(row): ids.append(rule_id); techs.extend(t.split(";")); types.add(rtype)
        except: pass
    return ids, sorted(set(techs)), types

import os
LABEL_OVERRIDES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "label_overrides.csv")

def load_label_overrides(path=LABEL_OVERRIDES_PATH):
    """Analyst overrides: rows of one malware file that the labeller left 'unresolved' but the analyst has confirmed as malicious.
    Columns: malware, src_ip, dst_ip, port, from_label, to_label, image_contains (optional), reason.  A row matches when its host pair (either direction)
    and a port (source OR destination) match and its current label equals from_label. The labeller's output column is never
    changed; tagged rows get ttp_review_status = analyst_override_malicious_technique_tagged."""
    if not os.path.exists(path): return []
    with open(path, newline="", encoding="utf-8") as f:
        return [{k: (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]

def _override_for(malware_name, row, overrides):
    label = norm_lower(row.get("process_lineage_label"))
    pair = frozenset((norm(row.get("flow_Src IP")), norm(row.get("flow_Dst IP"))))
    ports = {norm(row.get("flow_Src Port")), norm(row.get("flow_Dst Port"))}
    for ov in overrides:
        if (ov.get("malware") == malware_name and ov.get("from_label", "").lower() == label
                and frozenset((ov.get("src_ip"), ov.get("dst_ip"))) == pair and ov.get("port") in ports):
            ic = ov.get("image_contains", "").lower()          # optional: only rows whose Sysmon process image contains this text
            if ic and ic not in norm(row.get("sysmon_image")).lower(): continue
            return ov
    return None

def run_ttp_mapper(in_path, out_path, malware_name, overrides=None):
    print(f"\n{'='*70}\nTTP Mapping: {malware_name}\n{'='*70}")
    with open(in_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        fieldnames = list(reader.fieldnames)

    n_mal, n_unr, n_sigma_hit, n_elastic_hit = 0, 0, 0, 0
    ttp_counter = defaultdict(int)
    if overrides is None: overrides = load_label_overrides()
    ovs_for = [_override_for(malware_name, r, overrides) for r in rows]
    # context (repeat counts, benign counter-evidence) is built with the EFFECTIVE label, so overridden rows count like malicious ones
    build_context([dict(r, process_lineage_label=o.get("to_label", r.get("process_lineage_label"))) if o else r for r, o in zip(rows, ovs_for)])
    for ov in overrides:   # an overridden host pair/port is not "used by an unrelated process": drop the benign counter-evidence for it
        if ov.get("malware") == malware_name and ov.get("port", "").isdigit():
            CTX["benign_ports"].discard((frozenset((ov.get("src_ip"), ov.get("dst_ip"))), int(ov["port"])))
    n_override = 0

    for idx, r in enumerate(rows):
        for col in ("sigma_technique_ids","sigma_rule_ids","sigma_rule_type",
                    "elastic_technique_ids","elastic_rule_ids","elastic_rule_type","ttp_review_status"):
            r[col] = ""
        label = r.get("process_lineage_label")
        ov = ovs_for[idx]
        if label not in ("malicious","unresolved") and not ov: continue    # benign rows are checked only when an analyst override names them
        if label == "malicious": n_mal += 1
        elif label == "unresolved": n_unr += 1
        rn = dict(r)
        if ov: rn["process_lineage_label"] = ov.get("to_label", label)
        rn["flow_Protocol"] = PROTO_MAP.get(norm(r.get("flow_Protocol")), norm_lower(r.get("flow_Protocol")))
        s_ids, s_techs, s_types = tag_sigma(rn)
        if s_techs:
            r["sigma_technique_ids"] = ";".join(s_techs)
            r["sigma_rule_ids"] = ";".join(s_ids)
            r["sigma_rule_type"] = "mixed" if len(s_types) > 1 else next(iter(s_types))
            n_sigma_hit += 1
            for t in s_techs: ttp_counter[t] += 1
        e_ids, e_techs, e_types = tag_elastic(rn)
        if e_techs:
            r["elastic_technique_ids"] = ";".join(e_techs)
            r["elastic_rule_ids"] = ";".join(e_ids)
            r["elastic_rule_type"] = "mixed" if len(e_types) > 1 else next(iter(e_types))
            n_elastic_hit += 1
            for t in e_techs: ttp_counter[t] += 1
        if s_techs or e_techs:
            r["ttp_review_status"] = ("analyst_override_malicious_technique_tagged" if ov
                                       else "confirmed_malicious_technique_tagged" if label == "malicious"
                                       else "rule_matched_but_unconfirmed")
            if ov: n_override += 1

    out_fields = list(dict.fromkeys(fieldnames + [
        "sigma_technique_ids","sigma_rule_ids","sigma_rule_type",
        "elastic_technique_ids","elastic_rule_ids","elastic_rule_type","ttp_review_status"
    ]))
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=out_fields, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)

    total_tagged = n_sigma_hit + n_elastic_hit
    print(f"  Malicious checked: {n_mal} | Unresolved checked: {n_unr}")
    print(f"  Sigma hits: {n_sigma_hit} | Elastic hits: {n_elastic_hit} | Total tagged: {total_tagged}")
    if n_override: print(f"  Rows tagged through an analyst label override: {n_override}")
    print(f"  Top TTPs: {dict(sorted(ttp_counter.items(), key=lambda x: -x[1])[:5])}")
    print(f"  Written -> {out_path}")
    return n_mal, n_unr, n_sigma_hit, n_elastic_hit, ttp_counter

import os, sys
labeled_dir = "/mnt/user-data/uploads"
BATCHES = {
 "batch1": ("/mnt/user-data/outputs/final_output", [
    ("hw_labeled.csv","hw"),("sidewinder_labeled.csv","sidewinder"),("sliver_labeled.csv","sliver"),
    ("systembc_labeled.csv","systembc"),("trickbot_labeled__1_.csv","trickbot"),
    ("valleyrat_labeled.csv","valleyrat"),("wmrat_labeled.csv","wmrat"),("xworm_labeled.csv","xworm")]),
 "batch2": ("/mnt/user-data/outputs/final_output_batch2", [
    ("muddy3_labeled.csv","muddy3"),("njrat_labeled.csv","njrat"),("nw_labeled.csv","nw"),
    ("lazarus_labeled.csv","lazarus"),("magicrat_labeled.csv","magicrat"),
    ("lummastealer_labeled.csv","lummastealer"),("konirat_labeled.csv","konirat")]),
 "batch3": ("/mnt/user-data/outputs/final_output_batch3", [
    ("horus_labelled.csv","horus"),("gstealer_labelled.csv","gstealer"),("dcrat_labelled.csv","dcrat"),
    ("cobaltstrike_labeled.csv","cobaltstrike"),("chinotto_labeled.csv","chinotto"),
    ("brambul_labeled.csv","brambul"),("asyncrat_labeled.csv","asyncrat"),("adaptix_labeled.csv","adaptix")]),
}
if __name__ == "__main__":
    sel = sys.argv[1] if len(sys.argv) > 1 else "all"
    for bname, (final_dir, jobs) in BATCHES.items():
        if sel not in ("all", bname): continue
        os.makedirs(final_dir, exist_ok=True)
        summary = []
        for fn, name in jobs:
            in_path = os.path.join(labeled_dir, fn)
            out_path = os.path.join(final_dir, name+"_final.csv")
            if not os.path.exists(in_path):
                print(f"SKIP: {fn} not found"); summary.append((name,0,0,0,0,{})); continue
            r = run_ttp_mapper(in_path, out_path, name)
            summary.append((name,) + r)
        print("\n" + "="*90); print(f"{bname}: TTP MAPPING COMPLETE"); print("="*90)
        print("%-20s %10s %10s %12s %14s %15s" % ("Malware","Mal.rows","Unr.rows","Sigma hits","Elastic hits","Total tagged"))
        for s_ in summary:
            name, n_mal, n_unr, n_sigma, n_elastic, ttps = s_
            print("%-20s %10d %10d %12d %14d %15d" % (name, n_mal, n_unr, n_sigma, n_elastic, n_sigma+n_elastic))
