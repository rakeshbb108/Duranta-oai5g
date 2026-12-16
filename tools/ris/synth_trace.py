#!/usr/bin/env python3
"""Generate a synthetic RIS trace (same CSV format as the gNB) to validate ris_analyze.py.

Model: K UEs, RIS alternates every Ts between states that favour one UE at a time (RSRP high / low).
Each UE has a true max supportable MCS (cap_hi / cap_lo). The gNB runs a PF scheduler and a BLER-driven
outer loop (+-1 MCS per 100 ms window, OAI-like), so the MCS lags after every switch - exactly the effect
the analyzer should quantify. Ground-truth switch times are written next to the trace.
"""
import argparse, random

SLOT_S = 0.5e-3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="synth_trace.csv")
    ap.add_argument("--switches", default="synth_switches.csv")
    ap.add_argument("--ues", type=int, default=2)
    ap.add_argument("--ts", type=float, default=6.0, help="RIS switching interval (s)")
    ap.add_argument("--duration", type=float, default=90.0)
    ap.add_argument("--cap-hi", type=int, default=22)
    ap.add_argument("--cap-lo", type=int, default=12)
    ap.add_argument("--rsrp-hi", type=int, default=-102)
    ap.add_argument("--rsrp-lo", type=int, default=-113)
    ap.add_argument("--alpha", type=float, default=0.00005)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    K = a.ues
    t_base = 1_800_000_000 * 10**9
    bpr = lambda m: 60 + 28 * m  # bits per RB per MCS (only needs to be monotonic)
    rnti = [0x4000 + i for i in range(K)]
    state = 0
    next_switch = a.ts
    mcs = [10] * K
    bler = [0.1] * K
    win = [[0, 0] for _ in range(K)]  # [grants, fails] in the current 100 ms window
    thr = [1e-3] * K
    pending_retx = [None] * K
    sw = open(a.switches, "w")
    sw.write("t_ns,state\n")
    sw.write(f"{t_base},0\n")
    out = open(a.out, "w")
    out.write("kind,t_ns,frame,slot,rnti,mcs,rbs,tbs,round,layers,cqi,rsrp,bler,thr_bps\n")
    nslots = int(a.duration / SLOT_S)
    next_report = 0.0
    next_win = 0.1
    for n in range(nslots):
        t = n * SLOT_S
        tn = t_base + int(t * 1e9)
        if t >= next_switch:
            state = rnd.randrange(K) if K > 1 else 1 - state
            if rnd.random() < 0.0:
                pass
            next_switch += a.ts
            sw.write(f"{tn},{state}\n")
        fav = lambda u: (u == state) if K > 1 else (state == 0)
        cap = [a.cap_hi if fav(u) else a.cap_lo for u in range(K)]
        rsrp = [a.rsrp_hi if fav(u) else a.rsrp_lo for u in range(K)]
        if t >= next_report:  # RSRP report every 80 ms
            for u in range(K):
                out.write(f"R,{tn},-1,-1,{rnti[u]},-1,-1,-1,-1,-1,-1,{rsrp[u] + rnd.choice((-1, 0, 0, 1))},-1,-1\n")
            next_report += 0.08
        if n % 10 not in (0, 1, 2, 3, 4, 5):  # DL slots 6 of 10
            continue
        # PF pick (retx first)
        cand = [u for u in range(K) if pending_retx[u] is not None]
        if cand:
            u = cand[0]
            m, rd = pending_retx[u]
            rd += 1
        else:
            u = max(range(K), key=lambda x: bpr(cap[x]) / max(thr[x], 1e-9))
            m, rd = mcs[u], 0
        over = max(m - cap[u], 0)
        pfail = 0.02 if over == 0 else min(0.25 + 0.2 * over, 1.0)
        if rd > 0:
            pfail *= 0.3
        fail = rnd.random() < pfail
        tbs = int(106 * bpr(m) / 8)
        fr, sl = (n // 20) % 1024, n % 20
        out.write(f"G,{tn},{fr},{sl},{rnti[u]},{m},106,{tbs},{rd},1,-1,{rsrp[u]},{bler[u]:.6f},{thr[u]:.1f}\n")
        win[u][0] += 1
        if fail and rd < 3:
            pending_retx[u] = (m, rd)
        else:
            pending_retx[u] = None
        if rd == 0 and fail:
            win[u][1] += 1
        for x in range(K):  # PF average (EWMA per slot)
            thr[x] = (1 - a.alpha) * thr[x] + a.alpha * (tbs * 8 / SLOT_S if x == u else 0.0)
        if t >= next_win:  # OAI-like outer loop every 100 ms
            for x in range(K):
                g, f = win[x]
                if g:
                    bler[x] = 0.9 * bler[x] + 0.1 * (f / g)
                    if bler[x] < 0.05 and g > 3 and mcs[x] < 27:
                        mcs[x] += 1
                    elif bler[x] > 0.15 or g <= 3:
                        mcs[x] = max(mcs[x] - 1, 3)
                win[x] = [0, 0]
            next_win += 0.1
    out.close(); sw.close()


if __name__ == "__main__":
    main()
