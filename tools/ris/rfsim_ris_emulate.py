#!/usr/bin/env python3
"""Emulate RIS switching in rfsim by toggling the UE-side DL path loss over the UE telnet server.

The UE must run with:  --rfsimulator.[0].options chanmod --telnetsrv --telnetsrv.listenport <port>
and a channelmod section (see oai-ue/ue_free5gc_chanmod.conf, noise_power_dB = -90 recommended).

Writes the ground-truth switch times (epoch ns, same clock as the gNB trace t_ns) to a CSV so the
analyzer can be validated:  t_ns,state,ploss_db
"""
import argparse, random, socket, time


def telnet(port, cmds):
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    time.sleep(0.3)
    for c in cmds:
        s.sendall((c + "\n").encode())
        time.sleep(0.3)
    s.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=9091, help="UE telnet port")
    ap.add_argument("--ploss", type=float, nargs="+", default=[0.0, 40.0], help="path-loss states in dB (one per RIS state)")
    ap.add_argument("--period", type=float, default=6.0, help="switching interval Ts in seconds")
    ap.add_argument("--duration", type=float, default=60.0, help="total run time in seconds")
    ap.add_argument("--random", action="store_true", help="pick the next state at random (like the random RIS) instead of cycling")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="switches.csv")
    ap.add_argument("--noise-db", type=float, default=-90.0, help="set channel noise_power_dB first (keeps SINR from collapsing)")
    a = ap.parse_args()

    rnd = random.Random(a.seed)
    telnet(a.port, [f"channelmod modify 0 noise_power_dB {a.noise_db}"])
    t_end = time.time() + a.duration
    state = -1
    with open(a.out, "w") as f:
        f.write("t_ns,state,ploss_db\n")
        while time.time() < t_end:
            state = rnd.randrange(len(a.ploss)) if a.random else (state + 1) % len(a.ploss)
            telnet(a.port, [f"channelmod modify 0 ploss {a.ploss[state]}"])
            f.write(f"{time.time_ns()},{state},{a.ploss[state]}\n")
            f.flush()
            time.sleep(a.period)


if __name__ == "__main__":
    main()
