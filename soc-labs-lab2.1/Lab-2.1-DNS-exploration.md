# Lab 2.1: Exploring DNS

**Goal:** put a DNS resolver (Pi-hole) in front of the lab VM, then look at the same lookups from
four angles: `dig` from the client, the resolver's own query log, the packets on the wire, and the
IDS alert. Then hunt DNS abuse at scale in the SIEM.

## Environment

- VMware lab VM (Blue Team Fundamentals course)
- Suricata 4.1.3, started with the 2.1 config and only the emerging-dns rules:
  `sudo suricata -c /labs/2.1/data/suricata.yaml -S /labs/2.1/data/emerging-dns.rules -i ens33 -D`
- `systemd-resolved` stopped, so port 53 belongs to Pi-hole and nothing answers in the background
- Pi-hole, Elasticsearch 7 and Kibana 7.0.0 in Docker (`/labs/2.1/docker-compose.yml`)
- Data: my own DNS traffic, captured by Suricata to `lab2.1.pcap`, plus the course DNS dataset
  indexed in Kibana as `lab21-dns`

## What I did

### 1. Bring the stack up

Suricata first, with the DNS rules loaded, then `systemd-resolved` stopped and the containers
started with `docker-compose up -d`. `docker ps` shows what came up and on which ports: Pi-hole
(healthy, and it owns 53 on both tcp and udp, plus 80 and 443), `elasticsearch7:lab2.1-v2` on 9200
and Kibana 7.0.0 on 5601. Portainer is still running from an earlier lab; it has nothing to do with
2.1.

![docker-compose up and docker ps showing pihole, elasticsearch7 and kibana with their ports](lab2.1-01-lab-setup.jpg)

### 2. dig: the four record types

`dig @127.0.0.1 sec450.com A` came back with two Cloudflare addresses, `104.21.87.110` and
`172.67.169.100`, both with a 300 second TTL. Two A records for one name is normal: the client is
expected to pick one, and Cloudflare hands out two anycast addresses so it can move traffic if one
path degrades.

![dig A for sec450.com returning two Cloudflare addresses](lab2.1-02-dig-a.jpg)

TXT is where a domain owner can publish free-form text, and it is also a common way to move data
in and out of a network. This one is just a message from the lab:

```text
sec450.com.    300  IN  TXT  "Hello SEC450 lab 2.1! ;)"
```

![dig TXT for sec450.com returning the lab message](lab2.1-03-dig-txt.jpg)

NS tells you who is authoritative for the zone, which is who you would have to talk to about any
other record in it. Both name servers are Cloudflare, with a 21600 second (6 hour) TTL:

```text
sec450.com.  21600  IN  NS  opal.ns.cloudflare.com.
sec450.com.  21600  IN  NS  george.ns.cloudflare.com.
```

![dig NS for sec450.com returning the two Cloudflare name servers](lab2.1-04-dig-ns.jpg)

The PTR lookup is the interesting one. `dig @127.0.0.1 -x 104.21.87.110` came back **NXDOMAIN**,
with the SOA of the reverse zone in the authority section (`cruz.ns.cloudflare.com`), not a name:

![dig -x for 104.21.87.110 returning NXDOMAIN with Cloudflare's SOA](lab2.1-05-dig-ptr.jpg)

That is the lesson worth keeping: a PTR record is published by whoever owns the IP block, not by
whoever owns the domain that points at it. Cloudflare does not publish reverse records for these
anycast addresses, so there is nothing to find, no matter how the forward record is set up. Reverse
DNS is also not something a resolver can be trusted to give you for attribution, because the answer
is written by the network owner.

### 3. Wireshark: the same query on the wire

Suricata writes the traffic it sees to `lab2.1.pcap`, so the DNS lookups can be read back packet by
packet. Filtering on `dns.qry.name == "sec450.com" && dns.qry.type == 1` keeps only the A queries
for that name:

![Wireshark filtered on sec450.com A queries, showing queries and their responses](lab2.1-07-wireshark-a-filter.jpg)

Each query is followed by one or two responses with the same transaction ID (`0x18fa`, `0x72b6`,
`0x618f` in this capture). The ID is the whole mechanism: DNS over UDP has no connection, so the
client matches a response to its query by that 16 bit value plus the port. Each ID shows up twice
on the query side and twice on the response side because the client sent the same question to both
resolvers it was given (8.8.8.8 and 8.8.4.4) and both of them answered.

The same packet opened up in the detail pane shows what the filter is actually matching on, the
question section (`sec450.com`, type A, class IN) and the transaction ID:

![Wireshark packet detail for the sec450.com A query](lab2.1-08-wireshark-query-detail.jpg)

Changing the filter to `dns.qry.type == 16` shows the TXT lookup in the same capture, with the
string in the answer section instead of an address.

### 4. Pi-hole: the resolver's view

Pi-hole logs every query it handles, which is the view a SOC analyst actually works from. Searching
the Query Log for `sec450` shows the A and the TXT lookup, with the client, the record type, the
status and the reply:

![Pi-hole Query Log filtered on sec450, showing the A and TXT lookups](lab2.1-06-pihole-query-log.jpg)

Both rows say **OK (forwarded)**, not OK (cache), because nothing was cached for that name yet and
Pi-hole had to ask upstream. The client is `172.19.0.1`, the Docker bridge gateway, since Pi-hole
runs in a container. The Reply column gives the address for the A answer and `N/A` for TXT, because
the column only fills in for answers that are IP addresses.

### 5. Suricata: the same lookup as an alert

With `tail -f /var/log/suricata/fast.log` running in a second terminal, `dig @8.8.8.8 sec450.top A`
fired an alert immediately:

```text
12/16/2026-16:01:08.357944  [**] [1:2023883:2] ET DNS Query to a *.top domain - Likely Hostile [**]
[Classification: Potentially Bad Traffic] [Priority: 2] {UDP} 192.168.20.133:34508 -> 8.8.8.8:53
```

![dig against 8.8.8.8 for a .top domain next to the Suricata alert it triggered](lab2.1-09-suricata-alert.jpg)

The resolver in this step is 8.8.8.8, not Pi-hole, and that is the point of the exercise: a client
can always be pointed at another resolver, but the sensor on the interface still sees the packet.
The dig itself returned NXDOMAIN, so the domain does not exist, and the query was still worth
alerting on.

`grep 2023883` in the rules file shows why it fired:

```text
alert dns $HOME_NET any -> any any (msg:"ET DNS Query to a *.top domain - Likely Hostile";
dns_query; content:".top"; nocase; isdataat:!1,relative; ... classtype:bad-unknown;
sid:2023883; rev:2; ...)
```

![The sid 2023883 rule in emerging-dns.rules](lab2.1-10-suricata-rule.jpg)

Reading the rule from left to right: `alert dns` means it only applies to DNS traffic,
`$HOME_NET any -> any any` is any internal host asking anyone, `dns_query` means match on the query
name, `content:".top"; nocase` looks for the string with any case, and `isdataat:!1,relative` is
what makes it match only at the very end of the name, so `notreally.top.example.com` does not fire
it. It is a TLD rule, which is cheap and noisy by design: it is a triage lead, not a verdict.

### 6. Kibana: DNS at scale

The course dataset is indexed as `lab21-dns`. Discover with the fields that matter for DNS
(`src_ip`, `dest_ip`, `dns.rtype`, `dns.type`, `dns.rrname`, `dns.grouped.A`, `dns.grouped.CNAME`)
shows how much volume sits in a very short window: 4,288 events in about seven seconds on
27 March 2019.

![Kibana Discover on lab21-dns with the DNS fields selected](lab2.1-11-kibana-discover.jpg)

The dashboard **Lab 2.1 - DNS** puts the same data four ways. The heatmap is domain over time, and
one row is solid green while everything else is nearly blank:

![Heatmap of top domains over time, with contentdelivery.info dominating](lab2.1-12-kibana-heatmap.jpg)

The table next to it gives the numbers:

| Top level domain | Count |
|---|---|
| contentdelivery.info | **1,900** |
| google.com | 166 |
| h-cdn.com | 156 |
| apester.com | 80 |
| cnn.com | 56 |

Two more panels explain what kind of traffic that is. The DNS Types chart stacks the record types
per domain, and contentdelivery.info is almost all CNAME, MX and TXT with barely any A or AAAA,
while the ordinary domains (google.com, cnn.com, mozilla.org) are the other way round. The
Subdomains chart splits each domain by its leftmost label, and contentdelivery.info has around 200
distinct values, all of them random hex strings like `001a01bd94673ba7...` rather than words.

![DNS record types per domain and the unique subdomains per domain](lab2.1-13-kibana-types-subdomains.jpg)

That combination is the textbook DNS tunneling shape: one domain carrying most of the volume, a
huge number of unique subdomains, and record types that can hold arbitrary text (TXT, MX, CNAME)
instead of the A records a normal client asks for.

### 7. Cleanup

```bash
docker-compose down
sudo rm -f /var/log/suricata/*
sudo pkill Suricata-Main
sudo service systemd-resolved start
```

## Key findings

| Question | Answer |
|---|---|
| What sec450.com resolves to | `104.21.87.110` and `172.67.169.100`, both Cloudflare |
| The TXT record | `"Hello SEC450 lab 2.1! ;)"`, TTL 300 |
| Authoritative name servers | `opal.ns.cloudflare.com` and `george.ns.cloudflare.com`, TTL 21600 |
| PTR for 104.21.87.110 | NXDOMAIN, reverse zone owned by Cloudflare, not by the domain owner |
| Alert fired | sid 2023883, ET DNS Query to a *.top domain, on a `dig @8.8.8.8 sec450.top` |
| DNS volume in the SIEM | 4,288 events in a 7 second window |
| Top domain | contentdelivery.info, 1,900 queries, ~200 unique subdomains, CNAME/MX/TXT heavy |

## What I learned

- **The record type tells you what the name is for.** A is an address, NS is who is authoritative,
  TXT is free text, PTR is a name for an IP. A domain with no A record but plenty of TXT and MX is
  not serving a website, and that alone is worth a second look.
- **A PTR answer is not the domain owner's to give.** It belongs to the IP block owner, so it is
  absent for most anycast and cloud addresses and it is weak evidence when it is present.
- **Four views of one lookup, four different questions.** `dig` answers "what did I ask and what
  came back", the Pi-hole log answers "what did this client ask and did the resolver forward or
  serve it from cache", the pcap answers "what actually crossed the wire", and the IDS answers "is
  this a pattern worth an alert". During triage you need the last two, not the first.
- **A resolver can be bypassed, a sensor cannot.** Pointing dig at 8.8.8.8 skipped Pi-hole
  entirely, and Suricata still logged the query. That is why network detection does not depend on
  the client using the DNS server you configured.
- **TLD rules are cheap and noisy.** A `*.top` alert on its own means almost nothing; the value is
  in the rest of the picture, the volume, the subdomain count, the record mix.
- **Tunneling has a shape.** One domain with most of the queries, hundreds of random subdomains,
  and TXT/MX/CNAME instead of A. A heatmap makes that visible in seconds, which is the point of
  building it.

## Commands

```bash
cd /labs/2.1
sudo suricata -c data/suricata.yaml -S data/emerging-dns.rules -i ens33 -D   # IDS with DNS rules only
sudo service systemd-resolved stop                                            # free port 53
docker-compose up -d                                                          # Pi-hole + ES + Kibana

dig @127.0.0.1 sec450.com A
dig @127.0.0.1 sec450.com TXT
dig @127.0.0.1 sec450.com NS
dig @127.0.0.1 -x 104.21.87.110

tail -f /var/log/suricata/fast.log                                            # watch alerts live
dig @8.8.8.8 sec450.top A                                                     # trigger sid 2023883
grep 2023883 /labs/2.1/data/emerging-dns.rules                                # show the rule

docker-compose down                                                           # cleanup
```
