#!/usr/bin/env python3
"""
Prototipo de firewall de 4ta generación con IA (para laboratorio/VM Linux).

Capas:
  1. Reglas estáticas (lista negra de IPs, puertos prohibidos)
  2. Seguimiento de estado (flujos por 5-tupla, estilo stateful)
  3. Inspección por flujo (estadísticas de paquetes/bytes/duración)
  4. Motor de IA (Random Forest entrenado con CIC-IDS2017) -> decide ACCEPT/DROP

Uso:
  python3 firewall_ia.py train  dataset.csv      # entrena y guarda model.joblib
  sudo python3 firewall_ia.py run                # firewall inline (NFQUEUE)

Antes de 'run' (en la VM que actúa como router/gateway):
  sudo sysctl -w net.ipv4.ip_forward=1
  sudo iptables -I FORWARD -j NFQUEUE --queue-num 0

Dependencias:
  pip install scikit-learn pandas numpy joblib scapy NetfilterQueue
  (NetfilterQueue requiere: sudo apt install libnetfilter-queue-dev)
"""
import sys
import time
import logging

import joblib
import numpy as np

MODEL_PATH = "model.joblib"

# Columnas de CIC-IDS2017 que se pueden aproximar con tráfico en vivo
FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
]

# ---- Capa 1: reglas estáticas ------------------------------------------
BLOCKED_IPS = set()                 # IPs bloqueadas (manual o por la IA)
BLOCKED_PORTS = {23, 445, 3389}     # ejemplo: telnet, SMB, RDP

# ---- Parámetros del motor de IA ----------------------------------------
SCORE_EVERY = 10        # evaluar el flujo cada N paquetes
THRESHOLD = 0.80        # probabilidad mínima de ataque para bloquear
FLOW_TIMEOUT = 120      # segundos para limpiar flujos inactivos

logging.basicConfig(filename="firewall.log", level=logging.INFO,
                    format="%(asctime)s %(message)s")


# ======================= ENTRENAMIENTO ==================================
def train(csv_path):
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report
    from sklearn.model_selection import train_test_split

    df = pd.read_csv(csv_path)
    df.columns = df.columns.str.strip()
    df = df.replace([np.inf, -np.inf], np.nan).dropna()

    y = (df["Label"].str.upper() != "BENIGN").astype(int)
    X = df[FEATURES]

    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.3, stratify=y, random_state=42)

    clf = RandomForestClassifier(
        n_estimators=100, n_jobs=-1, class_weight="balanced", random_state=42)
    clf.fit(Xtr, ytr)

    print(classification_report(yte, clf.predict(Xte), target_names=["normal", "ataque"]))
    joblib.dump(clf, MODEL_PATH)
    print(f"Modelo guardado en {MODEL_PATH}")


# ======================= FIREWALL EN VIVO ===============================
def run():
    from netfilterqueue import NetfilterQueue
    from scapy.all import IP, TCP, UDP

    clf = joblib.load(MODEL_PATH)
    flows = {}  # 5-tupla -> estadísticas

    def features(f):
        dur = max(time.time() - f["t0"], 1e-6)
        tot_pk = f["fp"] + f["bp"]
        tot_by = f["fb"] + f["bb"]
        return [[
            f["dport"],
            dur * 1e6,                      # CIC usa microsegundos
            f["fp"], f["bp"], f["fb"], f["bb"],
            tot_by / dur, tot_pk / dur,
            tot_by / max(tot_pk, 1),
        ]]

    def cleanup():
        now = time.time()
        for k in [k for k, f in flows.items() if now - f["last"] > FLOW_TIMEOUT]:
            del flows[k]

    def handle(pkt):
        ip = IP(pkt.get_payload())

        # Capa 1: reglas estáticas
        if ip.src in BLOCKED_IPS:
            return pkt.drop()
        l4 = ip.getlayer(TCP) or ip.getlayer(UDP)
        if l4 is None:
            return pkt.accept()
        if l4.dport in BLOCKED_PORTS:
            logging.info("DROP puerto prohibido %s -> %s:%s", ip.src, ip.dst, l4.dport)
            return pkt.drop()

        # Capa 2: seguimiento de flujo (ambas direcciones)
        key = (ip.src, ip.dst, l4.sport, l4.dport, ip.proto)
        rkey = (ip.dst, ip.src, l4.dport, l4.sport, ip.proto)
        now = time.time()
        size = len(ip)
        if rkey in flows:
            f = flows[rkey]
            f["bp"] += 1
            f["bb"] += size
        else:
            f = flows.setdefault(key, {
                "t0": now, "last": now, "fp": 0, "bp": 0, "fb": 0, "bb": 0,
                "src": ip.src, "dport": l4.dport, "n": 0})
            f["fp"] += 1
            f["fb"] += size
        f["last"] = now
        f["n"] += 1

        # Capas 3 y 4: IA sobre las estadísticas del flujo
        if f["n"] % SCORE_EVERY == 0:
            p_attack = clf.predict_proba(features(f))[0][1]
            if p_attack >= THRESHOLD:
                BLOCKED_IPS.add(f["src"])
                logging.info("BLOQUEO IA %s (p=%.2f) puerto %s",
                             f["src"], p_attack, f["dport"])
                return pkt.drop()

        if len(flows) > 50000:
            cleanup()
        pkt.accept()

    nfq = NetfilterQueue()
    nfq.bind(0, handle)
    print("Firewall IA activo. Ctrl+C para salir.")
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "train":
        train(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "run":
        run()
    else:
        print(__doc__)
