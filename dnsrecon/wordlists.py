"""Built-in probe lists. Extend with --wordlist and --dkim-selector."""
CORE_TYPES = ["SOA", "NS", "A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV",
              "NAPTR", "DS", "DNSKEY", "CDS", "CDNSKEY", "NSEC3PARAM", "HTTPS",
              "SVCB"]
ALL_TYPES = CORE_TYPES + [
    "SPF", "PTR", "HINFO", "RP", "AFSDB", "LOC", "KX", "CERT", "DNAME", "APL",
    "SSHFP", "IPSECKEY", "RRSIG", "NSEC", "DHCID", "TLSA", "SMIMEA", "HIP",
    "OPENPGPKEY", "CSYNC", "ZONEMD", "EUI48", "EUI64", "URI"]

SERVICE_NAMES = {
    "_dmarc": "TXT", "_mta-sts": "TXT", "_smtp._tls": "TXT", "default._bimi": "TXT",
    "_443._tcp": "TLSA", "_443._tcp.www": "TLSA", "_25._tcp": "TLSA",
    **{f"{s}._tcp": "SRV" for s in (
        "_sip", "_sips", "_xmpp-client", "_xmpp-server", "_ldap", "_kerberos",
        "_imap", "_imaps", "_pop3s", "_submission", "_submissions",
        "_autodiscover", "_caldav", "_caldavs", "_carddav", "_carddavs",
        "_matrix", "_minecraft")},
    **{f"{s}._udp": "SRV" for s in ("_sip", "_kerberos", "_stun", "_turn")},
}

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2",
                  "s1", "s2", "dkim", "mail", "smtp", "fm1", "fm2", "fm3"]

SUBDOMAINS = """www mail smtp imap pop webmail mx mx1 mx2 ns ns1 ns2 ns3 ftp sftp
vpn remote gateway proxy api app apps dev test staging stage qa uat demo beta
admin portal dashboard login auth sso id blog shop store docs help support status
monitor grafana git gitlab jenkins ci registry cdn static assets media img images
files download db mysql postgres redis backup old new m mobile intranet internal
autodiscover autoconfig cpanel whm calendar chat meet voip sip""".split()
