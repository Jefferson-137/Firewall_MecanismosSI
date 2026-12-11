#!/usr/bin/env python3
"""
Firewall IA v2 (laboratorio, Linux). Solo modo 'run'; usa model.joblib.

Mejoras sobre v1:
  - El trafico se agrupa por IP de origen (ventanas de hasta 5 s), no por
    flujo individual: floods y escaneos se ven como un solo "flujo".
  - La regla de puertos prohibidos solo aplica a conexiones NUEVAS (SYN sin
    ACK o UDP), asi no descarta las respuestas legitimas.
  - Las features usan bytes de payload, como CICFlowMeter.
  - El bloqueo de la IA dura 60 s y luego se levanta solo.
  - Registra las primeras evaluaciones con su probabilidad (evidencia).

Uso:
  sudo ./venv/bin/python firewall_ia_v2.py
Variables opcionales: FW_IP (por defecto 192.168.56.10), THRESHOLD (0.70)
"""
import os
import socket
import struct
import time
import logging

import joblib

FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
]
FW_IP = os.environ.get("FW_IP", "192.168.56.10")
THRESHOLD = float(os.environ.get("THRESHOLD", "0.70"))
SCORE_EVERY = 10          # paquetes por ventana antes de evaluar
WINDOW = 5.0              # segundos de inactividad que reinician la ventana
BLOCK_SECONDS = 60        # duracion del bloqueo por IA
BLOCKED_PORTS = {23, 445, 3389}

logging.basicConfig(filename="firewall.log", level=logging.INFO,
                    format="%(asctime)s %(message)s")


def log(msg):
    logging.info(msg)
    print(msg, flush=True)


def parse(raw):
    """Devuelve (src, dst, proto, sport, dport, flags, payload) o None."""
    if len(raw) < 20 or (raw[0] >> 4) != 4:
        return None
    ihl = (raw[0] & 0x0F) * 4
    proto = raw[9]
    if proto not in (6, 17) or len(raw) < ihl + 8:
        return None
    total = struct.unpack("!H", raw[2:4])[0]
    src = socket.inet_ntoa(raw[12:16])
    dst = socket.inet_ntoa(raw[16:20])
    sport, dport = struct.unpack("!HH", raw[ihl:ihl + 4])
    if proto == 6:
        if len(raw) < ihl + 20:
            return None
        flags = raw[ihl + 13]
        hdr = (raw[ihl + 12] >> 4) * 4
    else:
        flags, hdr = 0, 8
    return src, dst, proto, sport, dport, flags, max(total - ihl - hdr, 0)


def run():
    from netfilterqueue import NetfilterQueue
    import pandas as pd

    clf = joblib.load("model.joblib")
    blocked = {}   # ip -> instante en que expira el bloqueo
    wins = {}      # ip de origen -> estadisticas de la ventana
    evals = [0]

    def score(w):
        dur = max(w["last"] - w["t0"], 1e-6)
        fp, bp, fb, bb = w["fp"], w["bp"], w["fb"], w["bb"]
        n, by = fp + bp, fb + bb
        row = [[w["dport"], dur * 1e6, fp, bp, fb, bb, by / dur, n / dur, by / n]]
        p = float(clf.predict_proba(pd.DataFrame(row, columns=FEATURES))[0][1])
        return p, dur

    def handle(pkt):
        try:
            info = parse(pkt.get_payload())
            if info is None:
                return pkt.accept()
            src, dst, proto, sport, dport, flags, payload = info
            now = time.time()
            origin = dst if src == FW_IP else src

            # Bloqueo vigente (o vencido)
            exp = blocked.get(origin)
            if exp:
                if now < exp:
                    return pkt.drop()
                del blocked[origin]
                log(f"DESBLOQUEO {origin}")

            # Capa 1: puertos prohibidos, solo conexiones nuevas
            nueva = (proto == 6 and (flags & 0x12) == 0x02) or proto == 17
            if src != FW_IP and nueva and dport in BLOCKED_PORTS:
                log(f"DROP puerto prohibido {src} -> {dst}:{dport}")
                return pkt.drop()

            # Capas 2-4: ventana por IP de origen + modelo de IA
            w = wins.get(origin)
            if w is None or now - w["last"] > WINDOW:
                w = wins[origin] = {"t0": now, "last": now, "fp": 0, "bp": 0,
                                    "fb": 0, "bb": 0, "dport": dport}
            w["last"] = now
            if src == origin:
                w["fp"] += 1
                w["fb"] += payload
                w["dport"] = dport
            else:
                w["bp"] += 1
                w["bb"] += payload
                w["dport"] = sport

            if w["fp"] + w["bp"] >= SCORE_EVERY:
                p, dur = score(w)
                evals[0] += 1
                detalle = (f"{origin} p={p:.2f} fwd={w['fp']} bwd={w['bp']} "
                           f"dur={dur * 1000:.2f}ms")
                del wins[origin]
                if p >= THRESHOLD:
                    blocked[origin] = now + BLOCK_SECONDS
                    log(f"BLOQUEO IA {detalle}")
                    return pkt.drop()
                if evals[0] <= 30 or p >= 0.5:
                    log(f"EVAL {detalle}")
            pkt.accept()
        except Exception as e:  # ante un error, dejar pasar el paquete
            log(f"ERROR {e!r}")
            pkt.accept()

    nfq = NetfilterQueue()
    nfq.bind(0, handle)
    print(f"Firewall IA v2 activo (FW_IP={FW_IP}, umbral={THRESHOLD}). Ctrl+C para salir.")
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()


if __name__ == "__main__":
    run()
