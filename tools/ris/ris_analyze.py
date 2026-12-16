#!/usr/bin/env python3
"""Analyse a RIS gNB trace (env RIS_TRACE_CSV) and estimate where DL throughput is lost.

Input CSV (written by the gNB, branch ris-trace):
    kind,t_ns,frame,slot,rnti,mcs,rbs,tbs,round,layers,cqi,rsrp,bler,thr_bps
    G = DL grant, R = SSB RSRP report, Q = CQI report (fields that do not apply are -1)

What it reports (per UE, and across UEs when there are two or more):
  * throughput, MCS, BLER, retransmission fraction, RSRP over time
  * RIS switch times (detected from the RSRP step, or given with --switches)
  * per switch: MCS settling time, BLER excursion, retransmissions, and an ESTIMATE of the
    throughput lost while the MCS lags behind the new channel ("lag loss")
  * for >= 2 UEs: fraction of grants going to the UE the RIS currently favours (paper Fig. 5)
    and how long the scheduler takes to follow a switch ("PF lag")

All loss numbers are estimates derived from the trace; read the notes printed with the summary.
Only needs numpy; matplotlib is optional (plots are skipped without it).
"""
import argparse
import csv
import math
import os
import sys
from collections import defaultdict

import numpy as np

TARGET_BLER = 0.10
BLER_UPPER = 0.15


# ----------------------------------------------------------------------------- loading
def load_trace(path):
    rows, bad = [], 0
    with open(path, newline="") as f:
        rd = csv.reader(f)
        hdr = next(rd, None)
        if hdr is None or hdr[:2] != ["kind", "t_ns"]:
            sys.exit(f"{path}: not a RIS trace (missing header)")
        n = len(hdr)
        for r in rd:
            if len(r) != n or r[0] not in "GRQ":
                bad += 1  # truncated last line after a kill, or garbage
                continue
            try:
                t = int(r[1])
                if t < 10**17:  # not a plausible epoch in ns
                    bad += 1
                    continue
                rows.append((r[0], t, int(r[2]), int(r[3]), int(r[4]), int(r[5]), int(r[6]), int(r[7]), int(r[8]),
                             int(r[9]), int(r[10]), int(r[11]), float(r[12]), float(r[13])))
            except ValueError:
                bad += 1
    if not rows:
        sys.exit(f"{path}: no valid rows")
    return rows, bad


class UE:
    def __init__(self, rnti):
        self.rnti = rnti
        self.g = defaultdict(list)  # grant columns
        self.rt, self.rv = [], []  # rsrp reports
        self.qt, self.qv = [], []  # cqi reports

    def finish(self):
        for k in self.g:
            self.g[k] = np.asarray(self.g[k])
        self.rt, self.rv = np.asarray(self.rt, float), np.asarray(self.rv, float)
        self.qt, self.qv = np.asarray(self.qt, float), np.asarray(self.qv, float)
        # RSRP samples also ride on grants (last report at the time of the grant); use them if no R rows
        if len(self.rt) == 0 and len(self.g["t"]):
            self.rt, self.rv = self.g["t"].astype(float), self.g["rsrp"].astype(float)

    @property
    def n_grants(self):
        return len(self.g["t"]) if "t" in self.g else 0


def build_ues(rows, t0, merge):
    ues = {}
    for kind, t, fr, sl, rnti, mcs, rbs, tbs, rnd, lay, cqi, rsrp, bler, thr in rows:
        ts = (t - t0) / 1e9
        u = ues.setdefault(rnti, UE(rnti))
        if kind == "G":
            for k, v in (("t", ts), ("mcs", mcs), ("rbs", rbs), ("tbs", tbs), ("round", rnd), ("cqi", cqi),
                         ("rsrp", rsrp), ("bler", bler)):
                u.g[k].append(v)
        elif kind == "R":
            u.rt.append(ts)
            u.rv.append(rsrp)
        else:
            u.qt.append(ts)
            u.qv.append(cqi)
    for u in ues.values():
        u.finish()
    ues = [u for u in ues.values() if u.n_grants or len(u.rt)]
    ues.sort(key=lambda u: min([u.g["t"][0]] if u.n_grants else [] + ([u.rt[0]] if len(u.rt) else [])))
    if merge and len(ues) > 1:  # sequential re-attachments of one UE (new RNTI each time)
        m = ues[0]
        for u in ues[1:]:
            for k in list(u.g.keys()):
                m.g[k] = np.concatenate([m.g[k], u.g[k]]) if k in m.g and len(m.g[k]) else u.g[k]
            m.rt, m.rv = np.concatenate([m.rt, u.rt]), np.concatenate([m.rv, u.rv])
            m.qt, m.qv = np.concatenate([m.qt, u.qt]), np.concatenate([m.qv, u.qv])
        order = np.argsort(m.g["t"]) if m.n_grants else []
        for k in m.g:
            m.g[k] = m.g[k][order]
        o = np.argsort(m.rt)
        m.rt, m.rv = m.rt[o], m.rv[o]
        ues = [m]
    return ues


# ----------------------------------------------------------------------------- switch detection
def runmedian(x, w):
    if len(x) < w:
        return x.copy()
    pad = w // 2
    xp = np.pad(x, pad, mode="edge")
    return np.array([np.median(xp[i:i + w]) for i in range(len(x))])


def detect_segments(t, v, min_swing, min_seg):
    """Two-level hysteresis detector on RSRP. Returns list of (t_start, t_end, state) or [] if no switching."""
    if len(v) < 10:
        return []
    s = runmedian(v.astype(float), 5)
    lo, hi = np.percentile(s, 10), np.percentile(s, 90)
    if hi - lo < min_swing:
        return []
    up, dn = lo + 0.6 * (hi - lo), lo + 0.4 * (hi - lo)
    state = 1 if s[0] > (lo + hi) / 2 else 0
    seg = [[t[0], None, state]]
    for ti, si in zip(t, s):
        if state == 0 and si >= up:
            state = 1
        elif state == 1 and si <= dn:
            state = 0
        else:
            continue
        seg[-1][1] = ti
        seg.append([ti, None, state])
    seg[-1][1] = t[-1]
    # merge segments shorter than min_seg into the previous one
    out = []
    for a, b, st in seg:
        if out and (b - a) < min_seg:
            out[-1][1] = b
        elif out and out[-1][2] == st:
            out[-1][1] = b
        else:
            out.append([a, b, st])
    return [tuple(x) for x in out]


# ----------------------------------------------------------------------------- per-UE metrics
def bits_per_rb_table(ues):
    acc = defaultdict(list)
    for u in ues:
        if not u.n_grants:
            continue
        m = u.g["round"] == 0
        for mcs, tbs, rbs in zip(u.g["mcs"][m], u.g["tbs"][m], u.g["rbs"][m]):
            if rbs > 0:
                acc[int(mcs)].append(8.0 * tbs / rbs)
    return {k: float(np.median(v)) for k, v in acc.items()}


def analyse_transitions(u, bpr, bounds, window, settle_tol, settle_n):
    """bounds: sorted switch times for this UE (boundaries between constant RIS states)."""
    out = []
    if not u.n_grants or len(bounds) < 1:
        return out
    gt, mcs, rnd = u.g["t"], u.g["mcs"], u.g["round"]
    bler, tbs, rbs = u.g["bler"], u.g["tbs"], u.g["rbs"]
    edges = [gt[0]] + list(bounds) + [gt[-1]]
    for i, ts in enumerate(bounds):
        pre_a, te = edges[i], edges[i + 2]
        post = (gt >= ts) & (gt < te)
        pre = (gt >= pre_a) & (gt < ts)
        n_post = int(post.sum())
        rec = dict(t=ts, n_post=n_post, direction="?", plateau_pre=float("nan"), plateau_post=float("nan"),
                   settle_s=float("nan"), bler_peak=float("nan"), bler_over_s=0.0, lag_loss_mbit=0.0,
                   excess_retx_mbit=0.0, seg_s=te - ts)
        if n_post < 8 or pre.sum() < 8:
            rec["note"] = "UE rarely scheduled in this segment"
            out.append(rec)
            continue
        tp, mp = gt[post], mcs[post]
        half = tp >= ts + 0.5 * (te - ts)
        plat_post = float(np.median(mp[half])) if half.sum() >= 3 else float(np.median(mp))
        tpre, mpre = gt[pre], mcs[pre]
        halfpre = tpre >= pre_a + 0.5 * (ts - pre_a)
        plat_pre = float(np.median(mpre[halfpre])) if halfpre.sum() >= 3 else float(np.median(mpre))
        rec["plateau_pre"], rec["plateau_post"] = plat_pre, plat_post
        rec["direction"] = "up" if plat_post > plat_pre + 1 else ("down" if plat_post < plat_pre - 1 else "flat")
        # settling time: first grant after which `settle_n` consecutive grants are within tol of the plateau
        ok = np.abs(mp - plat_post) <= settle_tol
        settle_idx = None
        for k in range(len(ok) - settle_n + 1):
            if ok[k:k + settle_n].all():
                settle_idx = k
                break
        rec["settle_s"] = float(tp[settle_idx] - ts) if settle_idx is not None else float("nan")
        # effect window: until settled, else the fixed window
        w_end = ts + (rec["settle_s"] if not math.isnan(rec["settle_s"]) else window)
        w_end = min(w_end, te)
        win = (gt >= ts) & (gt < w_end)
        bw = bler[win]
        if len(bw):
            rec["bler_peak"] = float(np.max(bw))
            tw = gt[win]
            rec["bler_over_s"] = float(np.sum(np.diff(np.append(tw, w_end))[bw > BLER_UPPER]))
        # lag loss: first transmissions sent at an MCS below the plateau
        if plat_post in bpr or int(plat_post) in bpr:
            pb = bpr.get(int(round(plat_post)))
            loss = 0.0
            for m_, r_, k_ in zip(mcs[win & (rnd == 0)], rbs[win & (rnd == 0)], range(win.sum())):
                if m_ < plat_post and int(m_) in bpr and pb is not None:
                    loss += r_ * max(pb - bpr[int(m_)], 0.0)
            rec["lag_loss_mbit"] = loss / 1e6
        # excess retransmissions versus the settled part of the segment
        base = (gt >= ts + 0.5 * (te - ts)) & (gt < te)
        if base.sum() >= 8 and win.sum() >= 1:
            base_frac = float(np.mean(rnd[base] > 0))
            wr = win & (rnd > 0)
            expect = base_frac * float(tbs[win].sum())
            rec["excess_retx_mbit"] = max(8.0 * float(tbs[wr].sum()) - 8.0 * expect, 0.0) / 1e6
        out.append(rec)
    return out


def timeseries(u, t_end, b):
    nb = int(math.ceil(t_end / b))
    ed = np.arange(nb + 1) * b
    tp = np.zeros(nb)
    cnt = np.zeros(nb)
    retx = np.zeros(nb)
    mcs_s = np.zeros(nb)
    bler_s = np.zeros(nb)
    if u.n_grants:
        idx = np.minimum((u.g["t"] / b).astype(int), nb - 1)
        np.add.at(tp, idx, 8.0 * u.g["tbs"] * (u.g["round"] == 0))
        np.add.at(cnt, idx, 1)
        np.add.at(retx, idx, (u.g["round"] > 0).astype(float))
        np.add.at(mcs_s, idx, u.g["mcs"])
        np.add.at(bler_s, idx, u.g["bler"])
    with np.errstate(invalid="ignore", divide="ignore"):
        ts = dict(t=ed[:-1], mbps=tp / b / 1e6, grants=cnt, retx_frac=np.where(cnt > 0, retx / cnt, np.nan),
                  mcs=np.where(cnt > 0, mcs_s / cnt, np.nan), bler=np.where(cnt > 0, bler_s / cnt, np.nan))
    # RSRP: last report at or before each bin start
    if len(u.rt):
        j = np.searchsorted(u.rt, ed[:-1], side="right") - 1
        ts["rsrp"] = np.where(j >= 0, u.rv[np.clip(j, 0, len(u.rv) - 1)], np.nan)
    else:
        ts["rsrp"] = np.full(nb, np.nan)
    return ts


# ----------------------------------------------------------------------------- cross-UE (PF) analysis
def pf_analysis(ues, t_end, b, follow_window, min_dwell):
    K = len(ues)
    nb = int(math.ceil(t_end / b))
    rs = np.full((K, nb), np.nan)
    gr = np.zeros((K, nb))
    for k, u in enumerate(ues):
        if len(u.rt):
            j = np.searchsorted(u.rt, np.arange(nb) * b, side="right") - 1
            v = u.rv[np.clip(j, 0, len(u.rv) - 1)].astype(float)
            v[j < 0] = np.nan
            rs[k] = v
        if u.n_grants:
            np.add.at(gr[k], np.minimum((u.g["t"] / b).astype(int), nb - 1), 1)
    rel = rs - np.nanmedian(rs, axis=1, keepdims=True)
    valid = ~np.isnan(rel).any(axis=0)
    fav = np.where(valid, np.nanargmax(np.where(np.isnan(rel), -1e9, rel), axis=0), -1)
    tot = gr.sum(axis=0)
    res = dict(K=K)
    sel = (fav >= 0) & (tot > 0)
    if sel.sum() == 0:
        return res
    got_fav = gr[fav[sel], np.nonzero(sel)[0]]
    res["fav_fraction"] = float(got_fav.sum() / tot[sel].sum())
    res["uniform_fraction"] = 1.0 / K
    # lag to follow a change of the favoured UE
    lags = []
    last, last_t = fav[0], 0
    for i in range(1, nb):
        if fav[i] >= 0 and fav[i] != last:
            if (i - last_t) * b >= min_dwell and last >= 0:
                new = fav[i]
                w = int(follow_window / b)
                seg = slice(i, min(i + w, nb))
                shares = gr[new, seg].cumsum() / np.maximum(gr[:, seg].sum(axis=0).cumsum(), 1)
                hit = np.nonzero(shares >= 0.5)[0]
                lags.append(dict(t=i * b, new_fav=new, lag_s=float(hit[0] * b) if len(hit) else float("nan")))
            last, last_t = fav[i], i
    res["switch_lags"] = lags
    return res


# ----------------------------------------------------------------------------- reporting
def nanmed(x):
    x = [v for v in x if not (isinstance(v, float) and math.isnan(v))]
    return float(np.median(x)) if x else float("nan")


def fmt(x, p=2):
    return "n/a" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{p}f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("trace", help="CSV written by the gNB (RIS_TRACE_CSV)")
    ap.add_argument("--out", default="ris_report", help="output directory")
    ap.add_argument("--switches", help="optional CSV with a t_ns column: ground-truth RIS switch times (same clock)")
    ap.add_argument("--merge-rntis", action="store_true", help="treat sequential RNTIs as the same UE (re-attach)")
    ap.add_argument("--bin", type=float, default=0.5, help="time-series bin in seconds")
    ap.add_argument("--min-swing", type=float, default=3.0, help="min RSRP swing (dB) to call it switching")
    ap.add_argument("--min-seg", type=float, default=1.0, help="ignore RSRP segments shorter than this (s)")
    ap.add_argument("--window", type=float, default=2.0, help="transient window (s) when the MCS never settles")
    ap.add_argument("--settle-tol", type=int, default=1, help="MCS tolerance for 'settled'")
    ap.add_argument("--settle-n", type=int, default=5, help="consecutive grants within tolerance for 'settled'")
    ap.add_argument("--no-plots", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    rows, bad = load_trace(a.trace)
    t0 = min(r[1] for r in rows)
    ues = build_ues(rows, t0, a.merge_rntis)
    t_end = (max(r[1] for r in rows) - t0) / 1e9
    names = [f"UE{i + 1}(rnti {u.rnti:#x})" for i, u in enumerate(ues)]
    bpr = bits_per_rb_table(ues)

    truth = None
    if a.switches:
        with open(a.switches, newline="") as f:
            sw = sorted(((int(r["t_ns"]) - t0) / 1e9, r.get("state")) for r in csv.DictReader(f))
        if sw and sw[0][1] is not None:  # a state column is present: repeats of the same state are not switches
            sw = [x for i, x in enumerate(sw) if i > 0 and x[1] != sw[i - 1][1]]
        truth = [x[0] for x in sw if 0 < x[0] < t_end]

    lines = []
    P = lines.append
    P(f"trace: {a.trace}   duration {t_end:.1f} s   rows {len(rows)} (skipped {bad} malformed)")
    P(f"UEs: {', '.join(names)}")
    allrec = {}
    ts_all = {}
    for k, u in enumerate(ues):
        ts_all[k] = timeseries(u, t_end, a.bin)
        g = u.g
        P("")
        P(f"== {names[k]}   grants {u.n_grants}   rsrp reports {len(u.rt)}   cqi reports {len(u.qt)}")
        if u.n_grants:
            new_bits = 8.0 * float(g["tbs"][g["round"] == 0].sum())
            P(f"   scheduled new-data throughput {new_bits / t_end / 1e6:.2f} Mbit/s (upper bound of goodput)")
            P(f"   mean MCS {g['mcs'].mean():.1f}   mean BLER {g['bler'].mean():.3f}   retx grants {100 * np.mean(g['round'] > 0):.1f}%"
              f"   mean RB/grant {g['rbs'].mean():.1f}")
        if len(u.rv):
            P(f"   RSRP min/median/max {u.rv.min():.0f} / {np.median(u.rv):.0f} / {u.rv.max():.0f} dBm")
        if truth is not None:
            bounds = truth
            P(f"   RIS switches: {len(bounds)} from --switches")
        else:
            segs = detect_segments(u.rt, u.rv, a.min_swing, a.min_seg) if len(u.rt) else []
            bounds = [s[0] for s in segs[1:]]
            if not segs:
                P("   RIS switching: not detected (RSRP swing below --min-swing)")
            else:
                P(f"   RIS switching detected from RSRP: {len(bounds)} switches, segment lengths median "
                  f"{np.median([s[1] - s[0] for s in segs]):.1f} s")
        recs = analyse_transitions(u, bpr, bounds, a.window, a.settle_tol, a.settle_n)
        allrec[k] = recs
        if recs:
            for d in ("up", "down"):
                r = [x for x in recs if x["direction"] == d]
                if r:
                    P(f"   {d:<4} transitions {len(r):>3}: median MCS settle {fmt(nanmed([x['settle_s'] for x in r]))} s, "
                      f"BLER peak {fmt(nanmed([x['bler_peak'] for x in r]), 3)}, "
                      f"time BLER>{BLER_UPPER} {fmt(nanmed([x['bler_over_s'] for x in r]))} s, "
                      f"lag loss {fmt(float(np.sum([x['lag_loss_mbit'] for x in r])))} Mbit, "
                      f"excess retx {fmt(float(np.sum([x['excess_retx_mbit'] for x in r])))} Mbit")
            few = sum(1 for x in recs if x.get("note"))
            if few:
                P(f"   {few} segments where this UE was rarely scheduled (no transient metrics)")
            lag = sum(x["lag_loss_mbit"] for x in recs)
            ret = sum(x["excess_retx_mbit"] for x in recs)
            if u.n_grants:
                tot = 8.0 * float(g["tbs"][g["round"] == 0].sum()) / 1e6
                P(f"   >> estimated recoverable: lag {lag:.1f} + retx {ret:.1f} Mbit = {100 * (lag + ret) / max(tot, 1e-9):.1f}% of scheduled data")

    pf = None
    if len(ues) >= 2:
        pf = pf_analysis(ues, t_end, 0.1, 5.0, 2.0)
        P("")
        P("== scheduler vs RIS (all UEs)")
        if "fav_fraction" in pf:
            P(f"   grants given to the currently favoured UE: {100 * pf['fav_fraction']:.1f}%  (no-opportunism baseline {100 * pf['uniform_fraction']:.0f}%)")
            lg = [x["lag_s"] for x in pf.get("switch_lags", [])]
            if lg:
                P(f"   time for PF to follow a switch (share>=50%): median {fmt(nanmed(lg))} s over {len(lg)} switches, "
                  f"{sum(1 for x in lg if math.isnan(x))} never within 5 s")
        else:
            P("   not enough overlapping RSRP/grant data")
    else:
        P("")
        P("(single UE: no PF/opportunism analysis)")

    P("")
    P("Notes: lag loss = first-transmission grants sent below the settled MCS, valued with bits-per-RB measured from this trace.")
    P("       excess retx = retransmitted bits in the transient above the settled retransmission rate. Both are estimates, not measurements.")
    txt = "\n".join(lines)
    print(txt)
    open(os.path.join(a.out, "summary.txt"), "w").write(txt + "\n")

    with open(os.path.join(a.out, "timeseries.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ue", "t", "mbps", "grants", "retx_frac", "mcs", "bler", "rsrp"])
        for k, ts in ts_all.items():
            for i in range(len(ts["t"])):
                w.writerow([names[k], f"{ts['t'][i]:.3f}", f"{ts['mbps'][i]:.3f}", int(ts["grants"][i]), f"{ts['retx_frac'][i]:.3f}",
                            f"{ts['mcs'][i]:.2f}", f"{ts['bler'][i]:.3f}", f"{ts['rsrp'][i]:.1f}"])
    with open(os.path.join(a.out, "transitions.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ue", "t", "direction", "plateau_pre", "plateau_post", "settle_s", "bler_peak", "bler_over_s",
                    "lag_loss_mbit", "excess_retx_mbit", "n_grants_in_segment"])
        for k, recs in allrec.items():
            for x in recs:
                w.writerow([names[k], f"{x['t']:.3f}", x["direction"], x["plateau_pre"], x["plateau_post"], x["settle_s"],
                            x["bler_peak"], x["bler_over_s"], x["lag_loss_mbit"], x["excess_retx_mbit"], x["n_post"]])

    if not a.no_plots:
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
        except Exception as e:  # noqa
            print(f"(plots skipped: {e})")
            return
        fig, ax = plt.subplots(4, 1, figsize=(11, 9), sharex=True)
        for k, ts in ts_all.items():
            ax[0].plot(ts["t"], ts["rsrp"], label=names[k])
            ax[1].plot(ts["t"], ts["mcs"], label=names[k])
            ax[2].plot(ts["t"], ts["bler"], label=names[k])
            ax[3].plot(ts["t"], ts["mbps"], label=names[k])
        for x in (truth if truth is not None else sorted({r["t"] for rr in allrec.values() for r in rr})):
            for A in ax:
                A.axvline(x, color="gray", lw=0.6, ls=":")
        for A, yl in zip(ax, ("RSRP (dBm)", "mean MCS", "mean BLER", "Mbit/s (new data)")):
            A.set_ylabel(yl)
            A.grid(alpha=0.3)
        ax[2].axhline(TARGET_BLER, color="k", lw=0.5)
        ax[0].legend(loc="upper right", fontsize=8)
        ax[3].set_xlabel("time (s)")
        fig.tight_layout()
        fig.savefig(os.path.join(a.out, "timeseries.png"), dpi=110)
        plt.close(fig)

        fig, ax = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
        for k, u in enumerate(ues):
            for d, A in (("up", ax[0]), ("down", ax[1])):
                for x in allrec.get(k, []):
                    if x["direction"] != d or not u.n_grants:
                        continue
                    m = (u.g["t"] >= x["t"] - 1.0) & (u.g["t"] < x["t"] + 4.0)
                    A.plot(u.g["t"][m] - x["t"], u.g["mcs"][m], lw=0.6, alpha=0.5)
        ax[0].set_title("MCS around switches where the UE's channel improves")
        ax[1].set_title("... where it degrades")
        for A in ax:
            A.axvline(0, color="k", lw=0.5)
            A.set_xlabel("time since switch (s)")
            A.grid(alpha=0.3)
        ax[0].set_ylabel("MCS")
        fig.tight_layout()
        fig.savefig(os.path.join(a.out, "transitions.png"), dpi=110)
        plt.close(fig)


if __name__ == "__main__":
    main()
