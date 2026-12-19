# Lab 1.2: MISP Threat Intelligence Platform

A walkthrough of the threat intelligence side of a SOC: using MISP to store and correlate indicators, creating an event from an open-source report, and pushing that event into TheHive so it lands in the analyst queue as an alert.

## What this lab covers

- The role of a Threat Intelligence Platform (TIP) in a SOC, and how it feeds the incident management system
- Searching past events for an indicator that arrived from an IDS alert
- Creating a MISP event from an OSINT report, with IOCs imported in one shot
- Correlating the new event against intelligence already in the platform
- Pushing the published event to TheHive as an alert and accepting it as a case

## Environment

The SEC450 lab VM, with the 1.2 stack started through Docker Compose: MISP, TheHive, Cortex and Elasticsearch.

```
cd /labs/1.2
docker-compose up -d
```

## Walkthrough

### 1. Start with an indicator and no context

An IDS alert flags a connection to `141.105.71.116` but the vendor feed does not say what the address is. MISP already holds 1211 events pulled from the CIRCL OSINT feed, so the indicator can be looked up directly.

![MISP events list](lab1.2-01-misp-events.png)

### 2. Pivot from the IP to the campaign

Searching the address takes you straight to Event 110, *OSINT - Operation ShadowHammer*: the 2019 ASUS supply-chain attack, where a backdoored Live Update pushed a target list of MAC addresses. One indicator turned into a named campaign, its C2 domain, file names, motivation and attribution.

![ShadowHammer event](lab1.2-02-shadowhammer-event.png)

The event's attributes are the raw intelligence: the C2 domain `asushotfix[.]com`, the IP it resolved to, four malicious Live Update URLs, and the MD5 and SHA256 of the dropped payload.

![ShadowHammer attributes](lab1.2-03-shadowhammer-attributes.png)

### 3. Build the event myself

With the report in hand, the same information was entered manually as a new event, threat level High and analysis Ongoing.

![New event created](lab1.2-04-new-event-created.png)

The eight indicators were pasted into the Freetext Import Tool in one go. MISP detected each attribute's type on its own (domain, IP, URL, MD5, SHA256) and, before anything was saved, flagged that every one of them already existed in Event 110.

![Attributes imported](lab1.2-05-attributes-imported.png)

### 4. Correlation

The correlation graph shows the new event and the CIRCL event linked through the shared attributes, which is the point of a TIP: you find out at the moment of entry that this intelligence is already known.

![Correlation graph](lab1.2-06-correlation-graph.png)

### 5. Hand it to the analysts

Tagging the event `thehive` and publishing it is what triggers the integration. TheHive polls MISP once a minute for published events carrying that tag.

![Event published](lab1.2-07-event-published.png)

The alert arrives in TheHive with the event ID as its reference, the same title, the High severity and all eight attributes carried across.

![TheHive alerts](lab1.2-08-thehive-alerts.png)

The alert preview is where the analyst decides: false positive or real case. Every observable arrived with its MISP type and category tags intact, so no manual re-entry is needed.

![Alert preview](lab1.2-09-alert-preview.png)

### 6. Alert becomes a case

Accepting the alert creates a case with all eight observables attached and ready to investigate.

![Case observables](lab1.2-10-case-observables.png)

A closer look at the observable list itself, with the MISP type and category tags carried into the case:

![Case observables in detail](lab1.2-11-case-observables-zoom.png)

## What I took from it

- The loop runs both ways: intelligence feeds the investigation, and what the investigation sees should feed back to the intelligence team.
- Freetext import with automatic type detection is the difference between a tool analysts use and one they avoid.
- Correlation at import time gives an analyst context they would otherwise spend an hour rebuilding.
- The handoff between TIP and IMS only works when the data survives the trip: types, categories and tags all arrived intact.

## Tools

MISP, TheHive, Cortex, Elasticsearch, Docker Compose.
