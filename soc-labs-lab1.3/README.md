# Lab 1.3: SIEM with the Elastic Stack

**Goal:** use the Elastic Stack (Elasticsearch + Kibana) as a SIEM to investigate real honeypot
traffic, then build visualizations and an interactive dashboard from it.

## Environment

- VMware lab VM (Blue Team Fundamentals course)
- Elasticsearch and Kibana running in Docker (`/labs/1.3/docker-compose.yml`)
- Data: Suricata logs from a research honeypot exposed to the public internet, captured between
  2019-02-19 and 2019-03-29
- Index used: `suricata-flow` (layer 3/4 flow data), alongside the alert and HTTP indexes

## What I did

1. **Discover**: set an absolute time range (2019-02-19 00:00 to 2019-03-29 12:00), selected the
   `suricata-flow` index, and added the fields that matter for flow analysis: `source_ip`,
   `source_port`, `destination_ip`, `destination_port`, `application_protocol`,
   `geoip.country_name`, `geoip.as_org`. Saved the view as **Flow Logs**.
2. **Pie chart**: metric `Count`, bucket `Terms` on `destination_port`, labelled "Destination
   Port". Saved as **Count of Destination Port - Flow**.
3. **Area chart**: X-axis date histogram with a sub-bucket `Split Series` on
   `geoip.country_name.keyword`. Saved as **Count of Countries Over Time - Flow**.
4. **Dashboard**: added both visualizations plus the **Flow Logs** saved search, saved as **My first flow log dashboard** (a dashboard keeps its own stored time range).

## Key findings

| Question | Answer |
|---|---|
| Flow logs in the selected range | 774,140 |
| Most targeted destination port | **445 (SMB)** far ahead of the rest, then 22 (SSH) and 53 (DNS) |
| Traffic by source country | Russia, Ireland, Germany, Brazil and the US lead the volume over the period |

The geoIP fields (`country_name`, `as_org`) were not in the original Suricata logs. The SIEM added
them at ingestion, which is what makes the country view possible.

## Screenshots

### Discover: the flow logs and the fields that matter
![Discover with the flow fields selected](<screenshots01-discover-flow-logs.png>)

### Destination ports, 445 (SMB) on top
![Pie chart of destination ports](<screenshots02-pie-destination ports.png>)

### Traffic by source country over time
![Area chart of traffic by source country](<screenshots 03-area-countries-over-time.png>)

### One dashboard: both charts plus the raw log table
![The three-panel dashboard](<screenshots 04-dashboard.png>)

## What I learned

- **Buckets and metrics** are the whole game: a visualization is a question, the bucket is how you
  group the data, the metric is what you calculate on each group. The concept is the same in any
  SIEM, even when the vendor uses different words.
- Enrichment at ingestion (geoIP, ASN) turns raw flow logs into something you can reason about.
- A dashboard is not just a picture: selecting a slice or a country filters every panel at once,
  which is how you pivot during triage and threat hunting.
- The honeypot gives a clean baseline: every connection to it is a scan or an attack attempt,
  which is why port 445 (SMB) dominates, the classic internet background noise.

## Commands

```bash
cd /labs/1.3
docker-compose up -d     # start Elasticsearch + Kibana
docker-compose down      # shut the lab services down
```
