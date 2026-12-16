# RIS measurement tooling

Finds out where DL throughput is lost around RIS switches (the "headroom" step of the improvement plan).

| File | Purpose |
|---|---|
| `ris_analyze.py` | analyses a gNB trace: per-UE throughput/MCS/BLER/retx, switch detection, MCS settling time, estimated lag loss, PF-vs-RIS behaviour, plots |
| `rfsim_ris_emulate.py` | rfsim only: emulates RIS switching by toggling the UE DL path loss over telnet, logs ground-truth switch times |
| `synth_trace.py` | synthetic trace with known switch times, to sanity-check the analyzer |

## 1. Record a trace (gNB, branch `ris-trace` or later)
```
sudo -E RIS_TRACE_CSV=/path/trace.csv RIS_PF_ALPHA=0.00005 ./nr-softmodem -O <gnb.conf> ...
```
One row per DL grant (`G`), SSB RSRP report (`R`), CQI report (`Q`); `t_ns` is wall-clock epoch ns. Flushed about
once per second, so a killed gNB loses at most ~1 s. Run iperf3 DL during the recording so the gNB actually schedules data.
(`--do-ra` mode does NOT generate continuous traffic - use the core network path.)

## 2. Analyse
```
python3 ris_analyze.py trace.csv --out report/                # switches detected from RSRP steps
python3 ris_analyze.py trace.csv --switches switches.csv      # or ground truth: CSV with t_ns[,state] (same clock)
```
Outputs: `summary.txt`, `timeseries.csv/png`, `transitions.csv/png`. Options: `--merge-rntis` (UE re-attached),
`--min-swing` (dB needed to call it switching), `--bin`, `--settle-tol/--settle-n`.

## Reading the summary
- **settle**: time from a switch until the UE's MCS stays within `--settle-tol` of its new plateau.
- **lag loss**: first-transmission grants sent below the settled MCS, valued with bits-per-RB measured in the same trace (estimate).
- **excess retx**: retransmitted bits during the transient above the settled retransmission rate (estimate).
- **recoverable %**: (lag loss + excess retx) / scheduled data = the headroom a faster MCS rule could at most recover.
- **grants to favoured UE** (2+ UEs): paper Fig. 5 style; compare with the 1/K no-opportunism baseline.

## Validation done
- Synthetic trace (2 UEs, Ts = 6 s): all 5 true state changes detected within 0.01 s; transients, lag loss and PF share reported.
- Real rfsim trace: parsed (incl. a truncated last line); too little traffic for transient metrics (`--do-ra` sends ~1 grant/s).
- Not yet run on real traffic (needs the free5gc path with the UE as root) or the real RIS.
