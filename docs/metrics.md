# Hermes Scanner — Success Metrics

## Primary Metrics

### 1. Detection Accuracy
| Metric | Definition | Target |
|--------|-----------|--------|
| **Precision** | True positives / (True positives + False positives) | > 85% |
| **Recall** | True positives / (True positives + False negatives) | > 90% |
| **F1 Score** | Harmonic mean of precision and recall | > 87% |

### 2. Speed
| Metric | Definition | Target |
|--------|-----------|--------|
| **Time to Detection (TTD)** | Seconds from file landing in Downloads to popup appearing | < 5 minutes |
| **Analysis latency** | Time from scan start to DeepSeek response | < 10 seconds |

### 3. Reliability
| Metric | Definition | Target |
|--------|-----------|--------|
| **API Uptime** | % of scans that complete without fallback | > 95% |
| **Notification delivery** | % of analyses that result in a shown popup | > 99% |
| **Coverage** | % of file types that receive meaningful AI analysis | > 80% |

### 4. Operational
| Metric | Definition | Target |
|--------|-----------|--------|
| **False Positive Rate** | % of safe files flagged suspicious/dangerous | < 10% |
| **Alert Fatigue Score** | User dismissals without reading (subjective) | Low |
| **Actionability** | % of SUSPICIOUS/DANGEROUS reports with concrete remediation | > 90% |

---

## Risk Level Definitions

| Level | Criteria |
|-------|---------|
| `SAFE` | No suspicious patterns, known-good file type and source |
| `SUSPICIOUS` | Ambiguous patterns present — warrants manual review |
| `DANGEROUS` | Active malicious indicators: injection, exfil, persistence, C2 |

---

## Evaluation Protocol

To evaluate scanner accuracy, maintain a labelled test set:

```
test_files/
  safe/       # known-clean files (installers, docs, media)
  suspicious/ # dual-use tools (nmap, process explorers)
  dangerous/  # inert EICAR-style patterns mimicking real malware
```

Run monthly and log results to `.downloads_scanner/metrics.json`.
