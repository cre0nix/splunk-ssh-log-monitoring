# splunk-ssh-log-monitoring
SSH Log Monitoring Dashboard built with Splunk &amp; SPL - Detect brute-force, invalid logins, and attacker geo-location

# SSH Log Monitoring with Splunk

A Security Operations Centre (SOC) project focused on monitoring SSH authentication activity, identifying suspicious login patterns, and visualising potential brute-force attacks using Splunk Enterprise.

![SSH Monitoring Dashboard](screenshots/dashboard.png)

---

## Dashboard Overview

| Security Metric | Count |
|:---|---:|
| Total SSH Events | 1,200 |
| Successful Logins | 306 |
| Failed Logins | 305 |
| Invalid User Attempts | 286 |

## Key Findings

- `root` was the most targeted username during failed login attempts.
- Top attacker IP addresses generated 13 failed attempts each.
- Potential brute-force activity was visualised geographically using Splunk's `iplocation` command and Choropleth Map.

## Dashboard Panels

| No. | Panel | Visualisation |
|---:|---|---|
| 1 | Authentication Overview | Single Value |
| 2 | Failed Logins by Username | Bar Chart |
| 3 | Possible Brute Force by IP | Statistics Table |
| 4 | Brute Force Attack with Geolocation | Choropleth Map |

## Tools and Technologies

- **Splunk Enterprise** – Log monitoring and dashboard development.
- **Search Processing Language (SPL)** – Searching and analysing events.
- **JSON** – SSH log data format.

## Data Source Configuration

| Configuration | Value |
|---|---|
| Source | `ssh_logs_new.zip:./ssh_logs_new.json` |
| Host | `LinuxServer` |
| Sourcetype | `json-2` |

---

# SPL Queries

## Task 1: Authentication Overview

### 1. Total SSH Events

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2"
| stats count AS "Total SSH Events"
```

### 2. Successful Logins

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Successful SSH Login"
| stats count AS "Successful Logins"
```

### 3. Failed Logins

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Failed SSH Login"
| stats count AS "Failed Logins"
```

### 4. Invalid User Attempts

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Connection Without Authentication"
| stats count AS "Invalid User Attempts"
```

## Task 2: Login Activity Trends

### 5. Failed Logins by Username

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Failed SSH Login"
| top username
```

### 6. Possible Brute Force by IP Address

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Multiple Failed Authentication Attempts"
| top id.orig_h
```

## Task 3: Brute-Force Geolocation

### 7. Brute Force Attack with Geolocation

```spl
source="ssh_logs_new.zip:./ssh_logs_new.json" host="LinuxServer" sourcetype="json-2" event_type="Multiple Failed Authentication Attempts"
| table id.orig_h
| iplocation id.orig_h
| stats count by Country
| geom geo_countries featureIdField="Country"
```

---

## Project Outcome

This project demonstrates practical experience with Splunk-based security monitoring, SSH authentication analysis, SPL searches, suspicious IP investigation, and geographical visualisation of potential brute-force activity.

