#!/usr/bin/env python3
"""
Demo del motor de IA del firewall, sin VMs.
Toma flujos REALES del 30% de prueba (que el modelo nunca vio en el
entrenamiento) y muestra la decision que tomaria el firewall.

Uso (en la carpeta Firewall, donde estan dataset.csv y model.joblib):
    python demo_modelo.py
"""
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
]
THRESHOLD = 0.80  # el mismo umbral que usa firewall_ia.py

print("Cargando dataset y modelo (puede tardar un minuto)...")
df = pd.read_csv("dataset.csv")
df.columns = df.columns.str.strip()
df = df.replace([np.inf, -np.inf], np.nan).dropna()

y = (df["Label"].str.upper() != "BENIGN").astype(int)
X = df[FEATURES]

# Misma particion que en el entrenamiento (random_state=42)
_, Xte, _, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=42)
etiquetas = df.loc[Xte.index, "Label"]

clf = joblib.load("model.joblib")

# --- 1) Flujos de ejemplo: 5 normales y 5 ataques ---------------------
rng = np.random.RandomState(7)
idx_norm = rng.choice(Xte.index[yte == 0], 5, replace=False)
idx_atk = rng.choice(Xte.index[yte == 1], 5, replace=False)
muestra = list(idx_norm) + list(idx_atk)

print("\n=== Decision del firewall sobre flujos reales de prueba ===")
print(f"{'Etiqueta real':<22}{'Puerto':>7}{'p(ataque)':>11}   Decision")
print("-" * 58)
for i in muestra:
    p = clf.predict_proba(Xte.loc[[i]])[0][1]
    decision = "BLOQUEAR" if p >= THRESHOLD else "PERMITIR"
    print(f"{etiquetas[i]:<22}{int(Xte.loc[i, 'Destination Port']):>7}{p:>11.2f}   {decision}")

# --- 2) Resultado por tipo de ataque ----------------------------------
print("\n=== Deteccion por tipo de trafico (muestra de 50.000 flujos) ===")
sub = Xte.sample(50000, random_state=1)
prob = clf.predict_proba(sub)[:, 1]
res = pd.DataFrame({"Etiqueta": etiquetas[sub.index].values,
                    "bloqueado": prob >= THRESHOLD})
tabla = res.groupby("Etiqueta")["bloqueado"].agg(["count", "mean"])
tabla["mean"] = (tabla["mean"] * 100).round(1)
tabla.columns = ["flujos", "% bloqueado"]
print(tabla.sort_values("flujos", ascending=False).to_string())
print("\nBENIGN debe tener % bloqueado cercano a 0 (falsos positivos);")
print("los ataques deben tener % bloqueado alto (deteccion).")
